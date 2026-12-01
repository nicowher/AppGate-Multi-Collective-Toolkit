"""Menu C's field list and the rules for each value: the same checks the tools apply, under the current LAB_MODE."""
import os
import re
from typing import Any, Dict, Tuple

import config  # read at call time so LAB_MODE / CNSA_STRICT are current
from config import (
    APPLIANCE_FUNCTION_NAMES,
    CREDENTIALS_BACKUP_DIR,
    CREDENTIALS_FILENAME,
    SNMP_NAME_RE,
    STIG_PASSWORD_MIN_LEN,
)
from core.utils import REPO_ROOT, cnsa_strict
from core.checks import is_valid_host


CREDENTIALS_PATH = os.path.join(REPO_ROOT, CREDENTIALS_FILENAME)


BACKUP_FOLDER = os.path.join(REPO_ROOT, CREDENTIALS_BACKUP_DIR)


# key, label, secret. The order is the menu order on the Global and Overrides pages.
FIELDS: Tuple[Tuple[str, str, bool], ...] = (
    ("ssh_username", "SSH username", False),
    ("ssh_password", "SSH password", True),
    ("ssh_password_new", "New cz password (menu 4)", True),
    ("api_username", "API username", False),
    ("api_password", "API password", True),
)


FIELD_KEYS = tuple(key for key, _label, _secret in FIELDS)


# The SNMP levels on the Global and Overrides pages: credentials.json key, label, count unit.
SNMP_LEVELS: Tuple[Tuple[str, str, str], ...] = (
    ("snmp_users", "SNMP users", "user(s)"),
    ("snmp_system", "SNMP system info", "value(s)"),
    ("snmp_extra_lines", "SNMP extra lines", "line(s)"),
)


# Leaf names whose values are never shown, in the change list or anywhere else.
SECRET_KEYS = frozenset(
    {"ssh_password", "ssh_password_new", "api_password", "snmp_auth", "snmp_priv", "key", "admin_password",
     # snmp_users[].auth / .priv: SNMP passphrases.
     "auth", "priv"}
)


# Old names the loader still reads; a save writes the api_* names instead.
LEGACY_NAMES = (("admin_username", "api_username"), ("admin_password", "api_password"))


# Allowed-sources levels: appliance type -> the slots the GUI has for it.
_COMMON_SLOTS = ("ssh", "spa", "ping", "snmp")


ALLOW_TYPES: Tuple[str, ...] = ("all",) + tuple(APPLIANCE_FUNCTION_NAMES)


def allow_slots(kind: str) -> Tuple[str, ...]:
    """Slots that exist for one appliance type. Admin/API TLS is Controller and LogServer only; HTTPS is Portal only."""
    extra: Tuple[str, ...] = ()
    if kind in ("controller", "logServer"):
        extra = ("admin",)
    elif kind == "portal":
        extra = ("https",)
    return _COMMON_SLOTS[:2] + extra + _COMMON_SLOTS[2:]


NTP_KEY_CHOICES = ("SHA512", "SHA384", "SHA256")


# The appliance SSH user on AppGate boxes; offered when the Global field is empty.
DEFAULT_SSH_USER = "cz"


CLEAR_WORD = "clear"


DELETE_WORD = "delete"


def _lab() -> bool:
    """LAB_MODE as set now, so the editor checks exactly what the tools will."""
    return bool(getattr(config, "LAB_MODE", False))


def _snmp_min() -> int:
    """SNMP passphrase floor for the current mode (8 in LAB_MODE, STIG 15 otherwise)."""
    return int(config.SNMP_MIN_PASSPHRASE_LEN_LAB if _lab() else config.SNMP_MIN_PASSPHRASE_LEN_STIG)


def field_hint(key: str) -> str:
    """One line with the rule that applies under the current LAB_MODE / CNSA_STRICT, shown before the prompt."""
    lab = _lab()
    if key in ("auth", "priv"):
        return f"{_snmp_min()}+ characters, no spaces" + (" (LAB_MODE minimum)" if lab else " (STIG)") + "; auth and priv must differ."
    if key == "ssh_password_new":
        same_note = " The same as the SSH password makes menu 4 change only boxes that reject it."
        if lab:
            return "Any password (LAB_MODE: no STIG rules)." + same_note
        return (f"STIG: {STIG_PASSWORD_MIN_LEN}+ characters with upper, lower, digit and special."
                + same_note)
    if key == "snmp_name":
        return "1-32 letters, digits, underscore, dot or hyphen."
    if key in ("ssh_username", "api_username"):
        return "No spaces."
    if key in ("ssh_password", "api_password"):
        return "Typed hidden, entered twice."
    if key == "fqdn":
        return "Controller admin hostname (FQDN), or its IP."
    if key == "agip":
        return "Controller IP, tried when the FQDN does not answer (optional)."
    if key == "keyType":
        if lab:
            return "SHA512, SHA384 or SHA256 (MD5/SHA1 allowed in LAB_MODE). SHA384 needs a v25 Controller."
        if cnsa_strict():
            return "SHA512 or SHA384 for CNSA 2.0 (SHA256 is allowed with a warning). SHA384 needs a v25 Controller."
        return "SHA512, SHA384 or SHA256. SHA384 needs a v25 Controller."
    return ""


def _has_control(text: str) -> bool:
    """A control character in a field can become a second line in a config file on the box."""
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in text)


def field_error(key: str, value: str, bucket: Dict[str, Any], doc: Dict[str, Any]) -> str:
    """Why value is refused for key in this bucket (global or a collective), or "". Same rules the tools apply.

    The message names the rule, never the value.
    """
    if _has_control(value):
        return "contains a control character"
    if key in ("ssh_username", "api_username") and any(ch.isspace() for ch in value):
        return "must not contain spaces"
    if key == "snmp_name" and not re.fullmatch(SNMP_NAME_RE, value):
        return "use 1-32 letters, digits, underscore, dot or hyphen"
    if key in ("auth", "priv"):
        # One SNMP user's passphrase (bucket is that user's row).
        if len(value) < _snmp_min():
            return f"needs at least {_snmp_min()} characters"
        if any(ch.isspace() for ch in value):
            return "must not contain spaces"
        # DISA SNMPv3 wants distinct auth and priv secrets; LAB_MODE allows a match.
        other = str(bucket.get("priv" if key == "auth" else "auth") or "")
        if not _lab() and other and value == other:
            return f"must differ from the {'priv' if key == 'auth' else 'auth'} passphrase (LAB_MODE off)"
    if key == "ssh_password_new":
        # Equal to the SSH password is allowed: menu 4 then only changes boxes that reject it.
        if not _lab():
            from core.prompts import stig_password_errors

            errs = stig_password_errors(value)
            if errs:
                return "STIG check needs " + ", ".join(errs)
    if key == "fqdn" and not is_valid_host(value):
        return "enter an FQDN or IP address"
    if key == "agip" and not is_valid_host(value):
        return "enter an IP address or FQDN"
    return ""

