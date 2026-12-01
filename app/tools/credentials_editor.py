"""Menu C: create or edit credentials.json from the menu instead of a text editor.

Why a menu: the file holds every Controller, API, SSH and SNMP secret plus the
NTP and allowed-sources lists, and a typo in it used to surface only when a
tool stopped with E12/E19/E21 mid-run. Here each value gets the same check the
tools use (following the current LAB_MODE and CNSA_STRICT), secrets are typed
hidden and twice, and nothing is written until the operator has seen every
change and confirmed.

Layout: 1) Global defaults, 2) Collectives (1 view, 2 add), V) Review, S) Save,
Q) Quit. Global and per-collective pages list the same fields; NTP servers and
allowed sources open their own levels. A collective field left empty inherits
the global value, the same rule the tools apply.

Saving: the file on disk must be unchanged since it was opened; the old file is
copied to "Old credentials/" (owner-only, newest CREDENTIALS_BACKUP_KEEP kept);
the new file is written to a temporary file, made owner-only, checked, then
swapped in. The main menu comes back; every tool reads the file when it starts.

Secrets are never printed, logged, or shown in DEBUG: only "set" / "empty" /
"changed".
"""
import copy
import hashlib
import json
import os
import re
import sys
import time
from getpass import getpass
from typing import Any, Dict, Iterator, List, Optional, Tuple

_APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

import config  # noqa: E402 - read at call time so LAB_MODE / CNSA_STRICT are current
from config import (  # noqa: E402
    ALLOW_SOURCES_SLOT_PARENT,
    APPLIANCE_FUNCTION_NAMES,
    CREDENTIALS_BACKUP_DIR,
    CREDENTIALS_BACKUP_KEEP,
    CREDENTIALS_FILENAME,
    DEBUG,
    NTP_SHA384_MIN_PEER,
    SNMP_NAME_RE,
    STIG_PASSWORD_MIN_LEN,
)
from core.color import bad, caution, dim, good  # noqa: E402
from core.fileperm import FilePermError, require_private_file, restrict_to_owner  # noqa: E402
from core.utils import (  # noqa: E402
    HaltError,
    OperatorStop,
    REPO_ROOT,
    canonical_ntp_key_type,
    clean_for_terminal,
    cnsa_strict,
    is_valid_host,
    normalize_allow_source,
    ntp_key_error,
    print_error,
    prompt_yes,
    read_credentials_text,
)

CREDENTIALS_PATH = os.path.join(REPO_ROOT, CREDENTIALS_FILENAME)
BACKUP_FOLDER = os.path.join(REPO_ROOT, CREDENTIALS_BACKUP_DIR)

# key, label, secret. The order is the menu order on the Global and Overrides pages.
FIELDS: Tuple[Tuple[str, str, bool], ...] = (
    ("ssh_username", "SSH username", False),
    ("ssh_password", "SSH password", True),
    ("ssh_password_new", "New cz password (menu 4)", True),
    ("api_username", "API username", False),
    ("api_password", "API password", True),
    ("snmp_user", "SNMP user", False),
    ("snmp_auth", "SNMP auth passphrase", True),
    ("snmp_priv", "SNMP priv passphrase", True),
    ("rouser", "Read-only SNMP user (rouser)", False),
)
FIELD_KEYS = tuple(key for key, _label, _secret in FIELDS)
# Leaf names whose values are never shown, in the change list or anywhere else.
SECRET_KEYS = frozenset(
    {"ssh_password", "ssh_password_new", "api_password", "snmp_auth", "snmp_priv", "key", "admin_password"}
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
_BACKUP_RE = re.compile(r"^credentials-(\d{4}-\d{2}-\d{2}_\d{4})(?:_(\d+))?\.json$")


class _QuitEditor(Exception):
    """Q on any page: unwind to the top loop, which asks before discarding."""


class _SavedEditor(Exception):
    """S on any page saved the file: unwind to the top loop, which ends menu C (back to the main menu)."""


class EditorError(RuntimeError):
    """credentials.json cannot be opened or saved by menu C (E24). The message names the reason, never a value."""


# ---------------------------------------------------------------- file I/O


def file_digest(path: str) -> Optional[str]:
    """SHA-256 of the file bytes, or None when it does not exist. Used to spot an edit made elsewhere while menu C was open."""
    if not os.path.isfile(path):
        return None
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def blank_document() -> Dict[str, Any]:
    """Starting point when there is no credentials.json: every field empty, no servers, no Controllers."""
    doc: Dict[str, Any] = {key: "" for key in FIELD_KEYS}
    doc["ntp_servers"] = []
    doc["allowed_sources"] = {}
    doc["collectives"] = []
    return doc


def load_document(path: str) -> Tuple[Dict[str, Any], Optional[str]]:
    """Read credentials.json for editing: (document, digest). A missing file gives a blank document.

    A file that cannot be decoded or is not one JSON object raises EditorError:
    the editor must not overwrite a file it could not read, because the operator
    would lose whatever was in it. Unknown keys are kept as they are.
    """
    digest = file_digest(path)
    if digest is None:
        return blank_document(), None
    try:
        data = json.loads(read_credentials_text(path))
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        reason = "nested too deeply" if isinstance(exc, RecursionError) else str(exc)[:200]
        raise EditorError(f"Could not read {path}: {reason}") from None
    if not isinstance(data, dict):
        raise EditorError(f"{path} is a JSON {type(data).__name__}, not an object")
    if not isinstance(data.get("collectives", []), list):
        raise EditorError(f"{path}: collectives must be a list")
    return data, digest


def rename_legacy(doc: Dict[str, Any]) -> List[str]:
    """admin_username/admin_password -> api_* at the top level and in every collective. Returns where it happened.

    The loader reads both names; keeping both in one file meant two places to
    change one password. An api_* value already set wins and the old key is dropped.
    """
    done: List[str] = []
    buckets: List[Tuple[str, Dict[str, Any]]] = [("global", doc)]
    for i, col in enumerate(doc.get("collectives") or [], 1):
        if isinstance(col, dict):
            buckets.append((f"collective {i}", col))
    for where, bucket in buckets:
        for old, new in LEGACY_NAMES:
            if old not in bucket:
                continue
            value = bucket.pop(old)
            if not isinstance(value, str):
                # Not text, so it cannot be a user name or password; say it was dropped.
                done.append(f"{where}: {old} dropped (not text)")
                continue
            if not str(bucket.get(new) or "").strip():
                bucket[new] = value
            done.append(f"{where}: {old} -> {new}")
    return done


def move_single_controller(doc: Dict[str, Any]) -> List[str]:
    """Old layout (fqdn/agip at the top level, no collectives list) -> collectives[0]. Returns what moved.

    The tools still read that layout as collective 1. Moving it keeps the same
    meaning (every other top-level value stays global, which is what that one
    collective used) and lets the editor show and edit it like any other
    collective. Without the move, adding a collective made the tools ignore
    the top-level Controller.
    """
    cols = doc.get("collectives")
    fqdn = doc.get("fqdn") or doc.get("hostname")
    if (isinstance(cols, list) and cols) or not isinstance(fqdn, str) or not fqdn.strip():
        return []
    row: Dict[str, Any] = {"fqdn": fqdn.strip()}
    agip = doc.get("agip")
    if isinstance(agip, str) and agip.strip():
        row["agip"] = agip.strip()
    for key in ("fqdn", "hostname", "agip"):
        doc.pop(key, None)
    doc["collectives"] = [row]
    return [f"top-level Controller {fqdn.strip()} -> collective 1"]


def backup_name(mtime: float, existing: set) -> str:
    """credentials-YYYY-MM-DD_HHMM.json from the old file's last change (local time); _2, _3 on a clash."""
    base = time.strftime("credentials-%Y-%m-%d_%H%M", time.localtime(mtime))
    name = f"{base}.json"
    n = 2
    while name in existing:
        name = f"{base}_{n}.json"
        n += 1
    return name


def rotate_backups(folder: str, keep: int) -> List[str]:
    """Delete the oldest backups beyond keep. Only files with the backup name pattern are touched. Returns the names removed."""
    found = []
    for name in os.listdir(folder):
        m = _BACKUP_RE.match(name)
        if m:
            found.append(((m.group(1), int(m.group(2) or 1)), name))
    found.sort()
    removed = []
    for _key, name in found[: max(0, len(found) - max(1, keep))]:
        os.remove(os.path.join(folder, name))
        removed.append(name)
    return removed


def backup_file(path: str, folder: str, keep: int) -> str:
    """Copy path into folder as an owner-only backup named by its last change, then trim to keep. Returns the backup path.

    A copy, not a move: if the new file then fails to write, credentials.json
    is still in place. The copy keeps the original timestamps so the name and
    the file date agree.
    """
    os.makedirs(folder, exist_ok=True)
    restrict_to_owner(folder, directory=True)
    stat = os.stat(path)
    dest = os.path.join(folder, backup_name(stat.st_mtime, set(os.listdir(folder))))
    with open(path, "rb") as fh:
        raw = fh.read()
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, raw)
    finally:
        os.close(fd)
    os.utime(dest, (stat.st_atime, stat.st_mtime))
    restrict_to_owner(dest)
    rotate_backups(folder, keep)
    # print(f"DEBUG creds editor: backup {os.path.basename(dest)}")
    return dest


def write_document(path: str, doc: Dict[str, Any]) -> None:
    """Write doc to path atomically and owner-only.

    The text goes to a temporary file beside path, which is made owner-only
    and checked with the same rule the tools apply at load (require_private_file)
    before it replaces path. A failure removes the temporary file and leaves
    the old credentials.json untouched.
    """
    text = json.dumps(doc, indent=4, ensure_ascii=False) + "\n"
    tmp = f"{path}.tmp-{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        try:
            os.write(fd, text.encode("utf-8"))
        finally:
            os.close(fd)
        restrict_to_owner(tmp)
        require_private_file(tmp)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------- change list


def _flatten(obj: Any, path: str = "") -> Iterator[Tuple[str, Any]]:
    """Leaf values with readable paths (ntp_servers[1].hostname). Empty lists and objects are leaves too."""
    if isinstance(obj, dict) and obj:
        for key, value in obj.items():
            yield from _flatten(value, f"{path}.{key}" if path else str(key))
    elif isinstance(obj, list) and obj:
        for i, value in enumerate(obj, 1):
            yield from _flatten(value, f"{path}[{i}]")
    else:
        yield path, obj


def _leaf_name(path: str) -> str:
    """Last key of a flattened path, without a list index: collectives[1].api_password -> api_password."""
    return re.sub(r"\[\d+\]$", "", path.rsplit(".", 1)[-1])


def _show(value: Any) -> str:
    """A non-secret value for the change list, cleaned for the terminal and shortened."""
    if value in ("", None):
        return "empty"
    return clean_for_terminal(repr(value))[:80]


def _flat_changes(before: Dict[str, Any], after: Dict[str, Any]) -> List[str]:
    """Position-by-position differences of two nested values, one line each. Secrets show only set / changed / cleared.

    Used only for values the review has no better key for (unknown keys, a
    malformed list). Empty lists and objects are skipped as their own lines.
    """
    old = {p: v for p, v in _flatten(before) if v not in ([], {})}
    new = {p: v for p, v in _flatten(after) if v not in ([], {})}
    lines: List[str] = []
    for path in list(new) + [p for p in old if p not in new]:
        a, b = old.get(path, None), new.get(path, None)
        if path in old and path in new and a == b:
            continue
        line = _scalar_change(path, a, b, secret=_leaf_name(path) in SECRET_KEYS, existed=path in old)
        if line:
            lines.append(line)
    return lines


def _scalar_change(name: str, a: Any, b: Any, *, secret: bool, existed: bool = True) -> str:
    """One field's change as "name: ...", or "" when nothing changed. A secret shows only set / changed / cleared."""
    if a == b:
        return ""
    a_empty, b_empty = a in ("", None), b in ("", None)
    if a_empty and b_empty:
        return ""
    if secret:
        what = "set" if a_empty else "cleared" if b_empty else "changed"
        return f"{name}: {what} (hidden)"
    if a_empty:
        return f"{name}: added {_show(b)}" if not existed or a is None else f"{name}: {_show(a)} -> {_show(b)}"
    if b_empty:
        return f"{name}: removed (was {_show(a)})"
    return f"{name}: {_show(a)} -> {_show(b)}"


def _ntp_rows_by_host(rows: Any) -> Dict[str, Dict[str, Any]]:
    """NTP rows keyed by lower-case hostname (a bare string row becomes {"hostname": ...}); a second row for the same host gets #2."""
    out: Dict[str, Dict[str, Any]] = {}
    for row in rows if isinstance(rows, list) else []:
        item = {"hostname": row} if isinstance(row, str) else row if isinstance(row, dict) else None
        if item is None:
            continue
        key = str(item.get("hostname") or "").strip().lower() or "(no hostname)"
        name, n = key, 2
        while name in out:
            name, n = f"{key} #{n}", n + 1
        out[name] = item
    return out


def _ntp_changes(before: Any, after: Any) -> List[str]:
    """NTP servers matched by hostname, so removing the first server does not read as every server changing."""
    old, new = _ntp_rows_by_host(before), _ntp_rows_by_host(after)
    lines: List[str] = []
    for key in list(new) + [k for k in old if k not in new]:
        a, b = old.get(key), new.get(key)
        label = clean_for_terminal(str((b or a or {}).get("hostname") or key))
        if a is None:
            kt = str(b.get("keyType") or "")
            if kt:
                detail = f" ({canonical_ntp_key_type(kt)} key {b.get('keyNo') or '?'}, key {'set' if b.get('key') else 'missing'})"
            else:
                detail = " (key set, no key type)" if b.get("key") else " (no key)"
            lines.append(f"{label}: added{detail}")
        elif b is None:
            lines.append(f"{label}: removed")
        else:
            parts = [p for p in (
                _scalar_change("keyType", a.get("keyType"), b.get("keyType"), secret=False),
                _scalar_change("keyNo", str(a.get("keyNo") or ""), str(b.get("keyNo") or ""), secret=False),
                _scalar_change("key", a.get("key"), b.get("key"), secret=True),
            ) if p]
            if parts:
                lines.append(f"{label}: " + "; ".join(parts))
    return lines


def _allow_row_label(row: Any) -> str:
    """address/netmask on NIC (or Any) as written in the file, for matching and display."""
    if not isinstance(row, dict):
        return clean_for_terminal(repr(row))[:60]
    nic = str(row.get("nic") or "").strip() or "Any"
    return clean_for_terminal(f"{row.get('address')}/{row.get('netmask')} on {nic}")


def _allow_changes(before: Any, after: Any) -> List[str]:
    """Allowed-sources rows matched by type, slot and address/netmask/NIC: added and removed rows, one line each."""
    a_src = before if isinstance(before, dict) else {}
    b_src = after if isinstance(after, dict) else {}
    lines: List[str] = []
    for kind in list(b_src) + [k for k in a_src if k not in b_src]:
        a_block = a_src.get(kind) if isinstance(a_src.get(kind), dict) else {}
        b_block = b_src.get(kind) if isinstance(b_src.get(kind), dict) else {}
        for slot in list(b_block) + [s for s in a_block if s not in b_block]:
            a_val, b_val = a_block.get(slot), b_block.get(slot)
            # Only a list holds rows. Anything else (true, a number) is shown, not
            # iterated: iterating it crashed the review and so the whole menu.
            a_rows = [_allow_row_label(r) for r in a_val] if isinstance(a_val, list) else []
            b_rows = [_allow_row_label(r) for r in b_val] if isinstance(b_val, list) else []
            where = f"{clean_for_terminal(str(kind))} > {clean_for_terminal(str(slot))}"
            if b_val is not None and not isinstance(b_val, list) and a_val != b_val:
                lines.append(f"{where}: not a list ({type(b_val).__name__}); edit or delete it")
            lines += [f"{where}: added {r}" for r in b_rows if r not in a_rows]
            lines += [f"{where}: removed {r}" for r in a_rows if r not in b_rows]
    return lines


_SECTIONED = ("collectives", "ntp_servers", "allowed_sources")


def _bucket_changes(before: Dict[str, Any], after: Dict[str, Any], indent: str) -> List[str]:
    """One bucket (Global or a collective): its fields, then NTP servers and Allowed sources as sub-sections."""
    lines: List[str] = []
    for key in list(after) + [k for k in before if k not in after]:
        if key in _SECTIONED:
            continue
        a, b = before.get(key), after.get(key)
        if isinstance(a, (dict, list)) or isinstance(b, (dict, list)):
            sub_a = {key: a} if key in before else {}
            sub_b = {key: b} if key in after else {}
            lines += [indent + line for line in _flat_changes(sub_a, sub_b)]
            continue
        line = _scalar_change(str(key), a, b, secret=key in SECRET_KEYS, existed=key in before)
        if line:
            lines.append(indent + line)
    ntp = _ntp_changes(before.get("ntp_servers"), after.get("ntp_servers"))
    if ntp:
        lines += [f"{indent}NTP servers:"] + [f"{indent}  {line}" for line in ntp]
    allow = _allow_changes(before.get("allowed_sources"), after.get("allowed_sources"))
    if allow:
        lines += [f"{indent}Allowed sources:"] + [f"{indent}  {line}" for line in allow]
    return lines


def describe_changes(
    before: Dict[str, Any], after: Dict[str, Any], col_origin: Optional[List[Optional[int]]] = None
) -> List[str]:
    """Every difference as an indented tree (Global, then Collectives by FQDN). Secrets show only set / changed / cleared.

    Collectives are matched by identity when col_origin is given (for each
    row in after, its index in before, or None for a new row; the editor
    knows this exactly), else by FQDN. NTP servers are matched by hostname and
    allowed-sources rows by address. Position no longer decides, so removing
    the first collective reads as that collective removed, not as the next
    one renamed with its password cleared.
    """
    lines: List[str] = []
    glob = _bucket_changes(before, after, "  ")
    if glob:
        lines += ["Global:"] + glob
    a_cols = before.get("collectives") if isinstance(before.get("collectives"), list) else []
    b_cols = after.get("collectives") if isinstance(after.get("collectives"), list) else []
    pairs: List[Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]] = []
    used = set()
    for j, b in enumerate(b_cols):
        if not isinstance(b, dict):
            continue
        i: Optional[int] = None
        if col_origin is not None and j < len(col_origin):
            i = col_origin[j]
        elif col_origin is None:
            key = str(b.get("fqdn") or "").strip().lower()
            i = next((n for n, a in enumerate(a_cols) if isinstance(a, dict) and n not in used
                      and key and str(a.get("fqdn") or "").strip().lower() == key), None)
        if i is not None and i < len(a_cols) and isinstance(a_cols[i], dict):
            used.add(i)
            pairs.append((a_cols[i], b))
        else:
            pairs.append((None, b))
    for n, a in enumerate(a_cols):
        if isinstance(a, dict) and n not in used:
            pairs.append((a, None))
    col_lines: List[str] = []
    for a, b in pairs:
        label = clean_for_terminal(str((b or a or {}).get("fqdn") or "(no FQDN)"))
        if a is None:
            col_lines.append(f"  {label}: added")
            col_lines += _bucket_changes({"fqdn": b.get("fqdn")}, b, "    ")
        elif b is None:
            col_lines.append(f"  {label}: removed")
        else:
            inner = _bucket_changes(a, b, "    ")
            if inner:
                col_lines += [f"  {label}:"] + inner
    if col_lines:
        lines += ["Collectives:"] + col_lines
    return lines


def change_count(lines: List[str]) -> int:
    """Changed items in a review: every line except the section headings (which end in ":")."""
    return sum(1 for line in lines if not line.rstrip().endswith(":"))

def _lab() -> bool:
    """LAB_MODE as set now, so the editor checks exactly what the tools will."""
    return bool(getattr(config, "LAB_MODE", False))


def _snmp_min() -> int:
    """SNMP passphrase floor for the current mode (8 in LAB_MODE, STIG 15 otherwise)."""
    return int(config.SNMP_MIN_PASSPHRASE_LEN_LAB if _lab() else config.SNMP_MIN_PASSPHRASE_LEN_STIG)


def field_hint(key: str) -> str:
    """One line with the rule that applies under the current LAB_MODE / CNSA_STRICT, shown before the prompt."""
    lab = _lab()
    if key in ("snmp_auth", "snmp_priv"):
        return f"{_snmp_min()}+ characters, no spaces" + (" (LAB_MODE minimum)" if lab else " (STIG)") + "; auth and priv should differ."
    if key == "ssh_password_new":
        same_note = " The same as the SSH password makes menu 4 change only boxes that reject it."
        if lab:
            return "Any password (LAB_MODE: no STIG rules)." + same_note
        return (f"STIG: {STIG_PASSWORD_MIN_LEN}+ characters with upper, lower, digit and special."
                + same_note)
    if key in ("snmp_user", "rouser"):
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
    if key in ("snmp_user", "rouser") and not re.fullmatch(SNMP_NAME_RE, value):
        return "use 1-32 letters, digits, underscore, dot or hyphen"
    if key in ("snmp_auth", "snmp_priv"):
        if len(value) < _snmp_min():
            return f"needs at least {_snmp_min()} characters"
        if any(ch.isspace() for ch in value):
            return "must not contain spaces"
        # DISA SNMPv3 wants distinct auth and priv secrets. The editor has both
        # values from credentials.json, so it can refuse a match here; LAB_MODE
        # keeps the old warning only.
        other = "snmp_priv" if key == "snmp_auth" else "snmp_auth"
        current_other = str(bucket.get(other) or doc.get(other) or "")
        if not _lab() and current_other and value == current_other:
            return f"must differ from the {'priv' if other == 'snmp_priv' else 'auth'} passphrase (LAB_MODE off)"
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


# ---------------------------------------------------------------- prompts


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


def _color_change(line: str) -> str:
    """Color one review line after its path: added/set green, removed/cleared red, a changed value yellow.

    Done at print time so describe_changes stays plain text (tests and logs).
    """
    path, sep, rest = line.partition(": ")
    if not sep:
        return line  # a section heading such as "Global:" or "  ctrl.example.com:"
    if rest.startswith(("added", "set ")):
        rest = good(rest)
    elif rest.startswith(("removed", "cleared")):
        rest = bad(rest)
    else:
        rest = caution(rest)
    return f"{path}{sep}{rest}"


# ---------------------------------------------------------------- the editor


class CredentialsEditor:
    """The open document, its starting copy, and the menus that change it. Nothing is written until save()."""

    def __init__(self, path: str = CREDENTIALS_PATH) -> None:
        """Load (or start) the document and apply the admin_* -> api_* rename so it shows in the change list."""
        self.path = path
        self.doc, self.digest = load_document(path)
        self.original = copy.deepcopy(self.doc)
        # Which original collective each row object is (by identity), so the
        # review can tell an edit from a remove-and-add even after a delete
        # shifts the list. Rows added later are not in this map.
        start_cols = self.doc.get("collectives") if isinstance(self.doc.get("collectives"), list) else []
        # The row objects themselves are kept too: once a deleted row is freed,
        # Python can give its id() to a newly added row, which then read as a
        # rename of the deleted collective.
        self._origin_rows = [row for row in start_cols if isinstance(row, dict)]
        self._origin = {id(row): i for i, row in enumerate(start_cols) if isinstance(row, dict)}
        self.renamed = rename_legacy(self.doc)
        self.renamed += move_single_controller(self.doc)
        self.saved = False

    # ----- shared helpers

    NAV_LINE = "   V) Review changes   S) Save   Q) Quit menu C"

    def nav(self, choice: str) -> bool:
        """V, S and Q on every page. True when handled here (V prints the review; S saves; Q unwinds to the top).

        S runs the same save as the top menu (every change shown, confirm,
        on-disk check, backup, owner-only write); after a save it unwinds to
        the top loop, which ends menu C. A declined or failed save stays on
        the page.
        """
        if choice == "v":
            self.review()
            return True
        if choice == "s":
            if self.save():
                raise _SavedEditor()
            return True
        if choice == "q":
            raise _QuitEditor()
        return False

    def collectives(self) -> List[Dict[str, Any]]:
        """The collectives list in the document, created when missing. Rows that are not objects are left alone and not shown."""
        cols = self.doc.get("collectives")
        if not isinstance(cols, list):
            cols = []
            self.doc["collectives"] = cols
        return cols

    def changes(self) -> List[str]:
        """The review tree: everything that differs from the file as opened."""
        cols = self.doc.get("collectives") if isinstance(self.doc.get("collectives"), list) else []
        origin = [self._origin.get(id(row)) for row in cols]
        return describe_changes(self.original, self.doc, origin)

    @staticmethod
    def _display(bucket: Dict[str, Any], key: str, secret: bool, *, colored: bool = True) -> str:
        """Value as shown on a page: secrets only set/empty. Set secrets green, empty dim (last column, so color cannot shift it)."""
        value = bucket.get(key)
        if value is not None and not isinstance(value, str):
            # true/false or a number: the tools stop on it (E21), so it must not read as empty.
            text = f"not text ({type(value).__name__}); tools stop with E21, enter a value"
            return caution(text) if colored else text
        if not isinstance(value, str) or not value.strip():
            return dim("empty") if colored else "empty"
        if secret:
            return good("set (hidden)") if colored else "set (hidden)"
        return clean_for_terminal(value)[:60]

    def _display_override(self, col: Dict[str, Any], key: str, secret: bool) -> str:
        """A collective field: its own value, or (dimmed) what it inherits from Global."""
        own = col.get(key)
        if isinstance(own, str) and own.strip():
            return self._display(col, key, secret)
        return dim(f"inherits global ({self._display(self.doc, key, secret, colored=False)})")

    def edit_field(self, bucket: Dict[str, Any], key: str, label: str, secret: bool, *, collective: bool) -> None:
        """Ask for one field until the value passes its check, or the operator keeps or clears it.

        Clearing a collective field removes it so the global value applies again;
        clearing a global field leaves it empty.
        """
        hint = field_hint(key)
        if hint:
            print(f"      {hint}")
        # The appliance SSH user is almost always cz: an empty Global field takes
        # it on Enter. A collective keeps "Enter = inherit global" instead.
        default_user = key == "ssh_username" and not collective and not str(bucket.get(key) or "").strip()
        if default_user:
            print(f"      Enter takes the usual appliance user: {DEFAULT_SSH_USER}.")
        while True:
            value = ask_secret(label) if secret else ask_value(label)
            if value == "" and default_user:
                value = DEFAULT_SSH_USER
            if value == "":
                return
            if value is None:
                if collective:
                    bucket.pop(key, None)
                else:
                    bucket[key] = ""
                print(f"      {label}: {'inherits global' if collective else 'cleared'}.")
                return
            if value == bucket.get(key):
                # Without this, re-typing the stored value looked like a change that
                # the review then did not list.
                print(f"      {label}: same as the current value; nothing changed.")
                return
            problem = field_error(key, value, bucket, self.doc)
            if problem:
                print(bad(f"      {label}: {problem}. Try again.", stream=sys.stderr), file=sys.stderr)
                continue
            bucket[key] = value
            if key in ("snmp_auth", "snmp_priv") and bucket.get("snmp_auth") and bucket.get("snmp_auth") == bucket.get("snmp_priv"):
                # Only reachable in LAB_MODE: field_error refuses a match otherwise.
                print("      WARNING: SNMP auth and priv are the same. DISA SNMPv3 wants distinct secrets.", file=sys.stderr)
            if key in ("ssh_password", "api_password") and not _lab():
                # Not refused: this is the password the boxes use today. Flag it so
                # it is rotated later (menu 4 for the cz password).
                from core.prompts import stig_password_errors

                gaps = stig_password_errors(value)
                if gaps:
                    print(f"      WARNING: {label} does not meet the STIG rules (needs {', '.join(gaps)}). "
                          "Kept as entered; change it later.", file=sys.stderr)
            return

    # ----- field pages (Global and a collective's Overrides)

    def fields_page(self, bucket: Dict[str, Any], title: str, *, collective: bool) -> None:
        """Numbered fields plus the NTP and allowed-sources levels. B returns."""
        while True:
            print(f"\n  {title}")
            for n, (key, label, secret) in enumerate(FIELDS, 1):
                shown = self._display_override(bucket, key, secret) if collective else self._display(bucket, key, secret)
                print(f"  {n:>2}) {label:<30} {shown}")
            n_ntp = len(bucket.get("ntp_servers") or []) if isinstance(bucket.get("ntp_servers"), list) else 0
            n_allow = self._allow_count(bucket.get("allowed_sources"))
            ntp_note = f"{n_ntp} server(s)" if n_ntp else ("inherits global" if collective else "none")
            allow_note = f"{n_allow} row(s)" if n_allow else ("inherits global" if collective else "none")
            print(f"  {len(FIELDS) + 1:>2}) {'NTP servers >':<30} {ntp_note}")
            print(f"  {len(FIELDS) + 2:>2}) {'Allowed sources >':<30} {allow_note}")
            print("   B) Back")
            print(self.NAV_LINE)
            choice = _ask("Select a number, B, V, S or Q: ").lower()
            if choice == "b":
                return
            if self.nav(choice):
                continue
            if not choice.isdigit() or not 1 <= int(choice) <= len(FIELDS) + 2:
                print("      Invalid choice.", file=sys.stderr)
                continue
            n = int(choice)
            if n <= len(FIELDS):
                key, label, secret = FIELDS[n - 1]
                self.edit_field(bucket, key, label, secret, collective=collective)
            elif n == len(FIELDS) + 1:
                self.ntp_page(bucket, title)
            else:
                self.allow_types_page(bucket, title)

    # ----- NTP servers

    @staticmethod
    def _ntp_rows(bucket: Dict[str, Any]) -> List[Any]:
        """The bucket's ntp_servers list, created when missing."""
        rows = bucket.get("ntp_servers")
        if not isinstance(rows, list):
            rows = []
            bucket["ntp_servers"] = rows
        return rows

    @staticmethod
    def _ntp_line(row: Any) -> str:
        """One server for the list: hostname, key type and number; the key only as set/none."""
        if isinstance(row, str):
            return clean_for_terminal(row)
        if not isinstance(row, dict):
            return "(not a server row; delete it)"
        host = clean_for_terminal(str(row.get("hostname") or "(no hostname)"))
        kt = str(row.get("keyType") or "")
        if not kt:
            return f"{host}  no key"
        return f"{host}  {canonical_ntp_key_type(kt)} key {row.get('keyNo') or '?'}  key {'set' if row.get('key') else 'missing'}"

    def ntp_page(self, bucket: Dict[str, Any], title: str) -> None:
        """List, add, edit and delete NTP servers for one bucket."""
        while True:
            rows = self._ntp_rows(bucket)
            print(f"\n  {title} > NTP servers")
            if not rows:
                print("      (none)")
            for n, row in enumerate(rows, 1):
                print(f"  {n:>2}) {self._ntp_line(row)}")
            print("   A) Add   E) Edit   D) Delete   B) Back")
            print(self.NAV_LINE)
            choice = _pick("Select A, E, D, B, V, S or Q: ", ["a", "e", "d", "b", "v", "s", "q"])
            if choice == "b":
                return
            if self.nav(choice):
                continue
            if choice == "a":
                row = _cancellable(self._ntp_form, {})
                if row:
                    rows.append(row)
                continue
            if not rows:
                print("      No servers yet.", file=sys.stderr)
                continue
            n = self._row_number(len(rows))
            if n is None:
                continue
            if choice == "d":
                if prompt_yes(f"      Delete {self._ntp_line(rows[n - 1])}? [y/N]: "):
                    rows.pop(n - 1)
                continue
            old = rows[n - 1]
            start = old if isinstance(old, dict) else {"hostname": old} if isinstance(old, str) else {}
            row = _cancellable(self._ntp_form, start)
            if row:
                rows[n - 1] = row

    @staticmethod
    def _row_number(count: int) -> Optional[int]:
        """Ask which row (1..count); None for a bad answer."""
        raw = _ask(f"      Which one (1-{count})? ")
        if raw.isdigit() and 1 <= int(raw) <= count:
            return int(raw)
        print("      Invalid row number.", file=sys.stderr)
        return None

    def _ntp_form(self, start: Dict[str, Any]) -> Optional[Dict[str, str]]:
        """Ask hostname, keyType (pick), keyNo and key; Enter keeps each current part. None when cancelled or refused.

        The finished row goes through ntp_key_error, the rule the load and the
        PUT use, so the file can never hold a row menu 5 would refuse.
        """
        from core.prompts import NTP_KEY_NO_MAX, ntp_key_no_ok

        cur_host = str(start.get("hostname") or "")
        cur_type = canonical_ntp_key_type(start.get("keyType")) if start.get("keyType") else ""
        cur_no = str(start.get("keyNo") or "")
        cur_key = str(start.get("key") or "")
        while True:
            host = _ask(f"      Hostname or IP [{cur_host or 'Enter cancels'}]: ") or cur_host
            if not host:
                # Enter on an empty required field cancels the form (Ctrl+C does
                # too, through _cancellable, and stays on this page).
                print("      Not added.")
                return None
            if not _has_control(host) and is_valid_host(host):
                break
            print("      Enter an IP address or FQDN (for example ntp.example.com).", file=sys.stderr)
        print(f"      {field_hint('keyType')}")
        options = list(NTP_KEY_CHOICES) + ["none"]
        for i, name in enumerate(options, 1):
            print(f"        {i}) {name}")
        keep_label = cur_type or "none"
        raw = _ask(f"      Key type 1-{len(options)} [Enter keeps {keep_label}]: ")
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            key_type = "" if options[int(raw) - 1] == "none" else options[int(raw) - 1]
        else:
            key_type = cur_type
        key_no, key = "", ""
        if key_type:
            if key_type == "SHA256" and cnsa_strict() and not _lab():
                print("      WARNING: SHA256 is below CNSA 2.0; SHA384 or SHA512 is preferred.", file=sys.stderr)
            if key_type == "SHA384":
                print(f"      Note: SHA384 needs a v{NTP_SHA384_MIN_PEER} Controller; test login checks it.")
            while True:
                key_no = _ask(f"      Key number 1-{NTP_KEY_NO_MAX} [{cur_no or 'Enter cancels'}]: ") or cur_no
                if not key_no:
                    print("      Not saved.")
                    return None
                if ntp_key_no_ok(key_no):
                    key_no = str(int(key_no))
                    break
                print(f"      Key number must be a whole number from 1 to {NTP_KEY_NO_MAX}.", file=sys.stderr)
            while True:
                first = getpass(f"      Key{' (Enter keeps the current key)' if cur_key else ''}: ").strip()
                if not first and cur_key:
                    key = cur_key
                    break
                if not first:
                    # A key type needs a key; Enter with nothing typed cancels the form.
                    print("      A key type needs a key. Not saved.")
                    return None
                if first == getpass("      Key again: ").strip():
                    key = first
                    break
                print(bad("      The two entries did not match. Try again.", stream=sys.stderr), file=sys.stderr)
        problem = ntp_key_error(host, key_type, key_no, key)
        if problem:
            print(f"      {problem}. Server not saved.", file=sys.stderr)
            return None
        row: Dict[str, str] = {"hostname": host}
        if key_type:
            row.update(keyType=key_type, keyNo=key_no, key=key)
        return row

    # ----- allowed sources

    @staticmethod
    def _allow_count(src: Any) -> int:
        """Total rows in an allowed_sources map (all types and slots)."""
        if not isinstance(src, dict):
            return 0
        total = 0
        for block in src.values():
            if isinstance(block, dict):
                total += sum(len(rows) for rows in block.values() if isinstance(rows, list))
        return total

    @staticmethod
    def _type_key(src: Dict[str, Any], kind: str) -> str:
        """The key already used in the file for this type (any case), else the canonical name."""
        for key in src:
            if str(key).replace(" ", "").lower() == kind.lower():
                return key
        return kind

    def allow_types_page(self, bucket: Dict[str, Any], title: str) -> None:
        """Level 1: appliance type ("all" applies to every box)."""
        while True:
            src = bucket.get("allowed_sources")
            if not isinstance(src, dict):
                src = {}
                bucket["allowed_sources"] = src
            print(f"\n  {title} > Allowed sources")
            for n, kind in enumerate(ALLOW_TYPES, 1):
                block = src.get(self._type_key(src, kind))
                count = self._allow_count({kind: block}) if isinstance(block, dict) else 0
                print(f"  {n:>2}) {kind:<20} {count} row(s)")
            print("   B) Back")
            print(self.NAV_LINE)
            choice = _ask("Select a number, B, V, S or Q: ").lower()
            if choice == "b":
                return
            if self.nav(choice):
                continue
            if not choice.isdigit() or not 1 <= int(choice) <= len(ALLOW_TYPES):
                print("      Invalid choice.", file=sys.stderr)
                continue
            kind = ALLOW_TYPES[int(choice) - 1]
            self.allow_slots_page(src, kind, title)

    def allow_slots_page(self, src: Dict[str, Any], kind: str, title: str) -> None:
        """Level 2: the slots that exist for this type (SSH, SPA, Admin, HTTPS, Ping, SNMP)."""
        standard = allow_slots(kind)
        while True:
            key = self._type_key(src, kind)
            block = src.get(key) if isinstance(src.get(key), dict) else {}
            # A slot already in the file with rows is listed even when it is not a
            # GUI slot for this type: menu 6 still applies it (or ignores an
            # unknown name), so it must be visible here to be reviewed or deleted.
            extra = [s for s, rows in block.items()
                     if s not in standard and isinstance(rows, list) and rows]
            slots = list(standard) + extra
            print(f"\n  {title} > Allowed sources > {kind}")
            for n, slot in enumerate(slots, 1):
                rows = block.get(slot)
                note = ""
                if slot in extra:
                    note = ("  (not a standard slot for this type)" if slot in ALLOW_SOURCES_SLOT_PARENT
                            else "  (unknown slot; menu 6 ignores it)")
                print(f"  {n:>2}) {clean_for_terminal(str(slot)):<8} {len(rows) if isinstance(rows, list) else 0} row(s){note}")
            print("   B) Back")
            print(self.NAV_LINE)
            choice = _ask("Select a number, B, V, S or Q: ").lower()
            if choice == "b":
                return
            if self.nav(choice):
                continue
            if not choice.isdigit() or not 1 <= int(choice) <= len(slots):
                print("      Invalid choice.", file=sys.stderr)
                continue
            self.allow_rows_page(src, kind, slots[int(choice) - 1], title)

    def allow_rows_page(self, src: Dict[str, Any], kind: str, slot: str, title: str) -> None:
        """Level 3: rows of address / netmask / NIC. Each row passes the same check menu 6 uses before a PUT."""
        while True:
            key = self._type_key(src, kind)
            block = src.get(key)
            rows = block.get(slot) if isinstance(block, dict) else None
            rows = rows if isinstance(rows, list) else []
            print(f"\n  {title} > Allowed sources > {kind} > {slot}")
            if not rows:
                print("      (none)")
            for n, row in enumerate(rows, 1):
                print(f"  {n:>2}) {self._allow_line(row)}")
            print("   A) Add   E) Edit   D) Delete   B) Back")
            print(self.NAV_LINE)
            choice = _pick("Select A, E, D, B, V, S or Q: ", ["a", "e", "d", "b", "v", "s", "q"])
            if choice == "b":
                return
            if self.nav(choice):
                continue
            if choice == "a":
                row = _cancellable(self._allow_form, {})
                if row:
                    # Type and slot are created only when the first row is added.
                    if not isinstance(src.get(key), dict):
                        src[key] = {}
                    if not isinstance(src[key].get(slot), list):
                        src[key][slot] = []
                    src[key][slot].append(row)
                continue
            if not rows:
                print("      No rows yet.", file=sys.stderr)
                continue
            n = self._row_number(len(rows))
            if n is None:
                continue
            if choice == "d":
                if prompt_yes(f"      Delete {self._allow_line(rows[n - 1])}? [y/N]: "):
                    rows.pop(n - 1)
                continue
            row = _cancellable(self._allow_form, rows[n - 1] if isinstance(rows[n - 1], dict) else {})
            if row:
                rows[n - 1] = row

    @staticmethod
    def _allow_line(row: Any) -> str:
        """address/netmask on NIC (or Any); a row the tools would refuse says so."""
        try:
            good = normalize_allow_source(row)
        except ValueError as exc:
            return f"(invalid: {exc}; edit or delete it)"
        return f"{good['address']}/{good['netmask']} on {good.get('nic') or 'Any'}"

    @staticmethod
    def _allow_form(start: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Ask address, netmask and NIC (Enter = Any). The row is normalized exactly as menu 6 will send it.

        Each field is checked as it is typed, so a bad entry is refused at the
        prompt that took it, with its own message. Before, a control character
        was taken as an address and the operator went through all three fields
        to be told only that the netmask was wrong.
        """
        import ipaddress

        cur_addr = str(start.get("address") or "")
        cur_mask = str(start.get("netmask") if start.get("netmask") is not None else "")
        cur_nic = str(start.get("nic") or "")
        print("      Address: IPv4 or IPv6 network (example 192.0.2.0). Netmask: prefix length (example 24).")
        while True:
            addr = _ask(f"      Address [{cur_addr or 'Enter cancels'}]: ") or cur_addr
            if not addr:
                print("      Not added.")
                return None
            try:
                if _has_control(addr):
                    raise ValueError
                ipaddress.ip_address(addr.split("%", 1)[0])
                break
            except ValueError:
                # print("DEBUG editor: allow address refused")
                print(bad("      Not an IP address (for example 192.0.2.0 or 2001:db8::). Try again "
                          "(Enter on an empty address cancels).", stream=sys.stderr), file=sys.stderr)
        while True:
            mask = _ask(f"      Netmask [{cur_mask or 'Enter cancels'}]: ") or cur_mask
            if not mask:
                print("      Not added.")
                return None
            try:
                # The shared rule menu 6 uses: whole number, in range for the
                # address family, 0 only on 0.0.0.0 or ::.
                normalize_allow_source({"address": addr, "netmask": mask})
                break
            except ValueError as exc:
                print(bad(f"      {exc}. Try again (Enter on an empty netmask cancels).", stream=sys.stderr), file=sys.stderr)
        while True:
            nic = _ask(f"      NIC (Enter = {cur_nic or 'Any'}, '-' = Any): ") or cur_nic
            if nic == "-":
                nic = ""
            try:
                return normalize_allow_source({"address": addr, "netmask": mask, "nic": nic})
            except ValueError as exc:
                print(bad(f"      {exc}. Try again ('-' = Any).", stream=sys.stderr), file=sys.stderr)

    # ----- collectives

    def collectives_page(self) -> None:
        """1) View configured, 2) Add, B) Back."""
        while True:
            count = len(self._rows())
            print("\n  Collectives")
            print(f"   1) View configured ({count} collective{'s' if count != 1 else ''})")
            print("   2) Add")
            print("   B) Back")
            print(self.NAV_LINE)
            choice = _pick("Select 1, 2, B, V, S or Q: ", ["1", "2", "b", "v", "s", "q"])
            if choice == "b":
                return
            if self.nav(choice):
                continue
            if choice == "1":
                self.view_collectives()
            else:
                self.add_collective()

    def _rows(self) -> List[Tuple[int, Dict[str, Any]]]:
        """(display number, row) for every collective row that is an object."""
        return [(i, col) for i, col in enumerate(self.collectives(), 1) if isinstance(col, dict)]

    def _overrides(self, col: Dict[str, Any]) -> str:
        """Names of the fields this collective sets itself, for the table."""
        names = [key for key in FIELD_KEYS if isinstance(col.get(key), str) and col[key].strip()]
        if isinstance(col.get("ntp_servers"), list) and col["ntp_servers"]:
            names.append("ntp_servers")
        if self._allow_count(col.get("allowed_sources")):
            names.append("allowed_sources")
        return ", ".join(names) or "none (all global)"

    def view_collectives(self) -> None:
        """Table of number, FQDN, IP and overrides. A number opens that collective; T tests every one."""
        while True:
            rows = self._rows()
            print("\n  Configured collectives")
            if not rows:
                print("      (none yet; use 2) Add)")
                return
            print(f"   {'#':>2}  {'Controller FQDN':<32} {'IP':<18} Overrides")
            for i, col in rows:
                fqdn = clean_for_terminal(str(col.get("fqdn") or ""))[:32]
                agip = clean_for_terminal(str(col.get("agip") or ""))[:18]
                print(f"   {i:>2}  {fqdn:<32} {agip:<18} {self._overrides(col)}")
            print("   T) Test login on all   B) Back")
            print(self.NAV_LINE)
            choice = _ask("Select a number, T, B, V, S or Q: ").lower()
            if choice == "b":
                return
            if self.nav(choice):
                continue
            if choice == "t":
                for i, col in rows:
                    self.test_login(i, col)
                continue
            numbers = {str(i): col for i, col in rows}
            if choice in numbers:
                self.collective_page(int(choice), numbers[choice])
                continue
            print("      Invalid choice.", file=sys.stderr)

    def _fqdn_taken(self, fqdn: str, skip: Optional[Dict[str, Any]] = None) -> bool:
        """True when another collective already uses this FQDN (tools stop with E05 on a duplicate)."""
        for _i, col in self._rows():
            if col is not skip and str(col.get("fqdn") or "").strip().lower() == fqdn.lower():
                return True
        return False

    def _ask_fqdn(self, current: str, skip: Optional[Dict[str, Any]]) -> str:
        """FQDN prompt with the host check and the duplicate check. Enter keeps current; with no current value it returns "" (cancel)."""
        print(f"      {field_hint('fqdn')}")
        while True:
            value = _ask(f"      Controller FQDN [{current or 'Enter cancels'}]: ") or current
            if not value:
                return ""
            problem = field_error("fqdn", value, {}, self.doc)
            if problem:
                print(f"      FQDN: {problem}.", file=sys.stderr)
                continue
            if self._fqdn_taken(value, skip):
                print("      Another collective already uses that FQDN.", file=sys.stderr)
                continue
            return value

    def _ask_agip(self, current: str) -> str:
        """Controller IP prompt. Enter keeps; 'clear' removes it."""
        print(f"      {field_hint('agip')}")
        while True:
            raw = _ask(f"      Controller IP [{current or 'none'}] (Enter keeps, '{CLEAR_WORD}' empties): ")
            if not raw:
                return current
            if raw.lower() == CLEAR_WORD:
                return ""
            problem = field_error("agip", raw, {}, self.doc)
            if not problem:
                return raw
            print(f"      Controller IP: {problem}.", file=sys.stderr)

    def add_collective(self) -> None:
        """New collective: FQDN (required, unique) and IP. Everything else inherits Global until set."""
        print("\n  Add a collective")
        fqdn = self._ask_fqdn("", None)
        if not fqdn:
            print("      Not added.")
            return
        agip = self._ask_agip("")
        row: Dict[str, Any] = {"fqdn": fqdn}
        if agip:
            row["agip"] = agip
        self.collectives().append(row)
        print(f"      Added collective {len(self.collectives())}: {fqdn}. Other fields inherit Global until set.")

    def collective_page(self, number: int, col: Dict[str, Any]) -> None:
        """One collective: FQDN, IP, overrides, test login, CA file, delete."""
        while True:
            fqdn = clean_for_terminal(str(col.get("fqdn") or ""))
            print(f"\n  Collective {number}: {fqdn}")
            print(f"   1) Controller FQDN      {fqdn or 'empty'}")
            print(f"   2) Controller IP        {clean_for_terminal(str(col.get('agip') or '')) or 'none'}")
            print(f"   3) Overrides >          {self._overrides(col)}")
            print(f"   4) Controller CA file   {self._ca_status(col)}")
            print("   T) Test login   D) Delete this collective   B) Back")
            print(self.NAV_LINE)
            choice = _pick("Select 1-4, T, D, B, V, S or Q: ", ["1", "2", "3", "4", "t", "d", "b", "v", "s", "q"])
            if choice == "b":
                return
            if self.nav(choice):
                continue
            if choice == "1":
                col["fqdn"] = self._ask_fqdn(str(col.get("fqdn") or ""), col)
            elif choice == "2":
                agip = self._ask_agip(str(col.get("agip") or ""))
                if agip:
                    col["agip"] = agip
                else:
                    col.pop("agip", None)
            elif choice == "3":
                self.fields_page(col, f"Collective {number} ({fqdn}) overrides", collective=True)
            elif choice == "4":
                self.ca_import(col)
            elif choice == "t":
                self.test_login(number, col)
            elif choice == "d":
                typed = _ask(f"      Type {DELETE_WORD} to remove collective {number} ({fqdn}): ")
                if typed == DELETE_WORD:
                    self.collectives().remove(col)
                    print(f"      Collective {number} removed (saved only when you save).")
                    return
                print("      Not deleted.")

    # ----- Controller CA file

    @staticmethod
    def _ca_status(col: Dict[str, Any]) -> str:
        """found / missing, from the same file names login looks for."""
        from core.ca_pin import ca_candidates

        fqdn = str(col.get("fqdn") or "").strip()
        if not fqdn:
            return "set the FQDN first"
        try:
            path = ca_candidates(fqdn)[0]
        except Exception as exc:  # noqa: BLE001 - a name clash is shown, not fatal here
            return f"cannot check ({exc})"
        return f"found ({os.path.basename(path)})" if os.path.isfile(path) else f"missing (expected certs/{os.path.basename(path)})"

    def ca_import(self, col: Dict[str, Any]) -> None:
        """Copy an exported Controller CA into certs/ under the expected name, after the login checks."""
        from core.ca_pin import CaPinError, install_ca_file

        fqdn = str(col.get("fqdn") or "").strip()
        if not fqdn:
            print("      Set the Controller FQDN first.", file=sys.stderr)
            return
        print(f"      CA file: {self._ca_status(col)}")
        print("      Export the CA from the Controller Admin UI (the .cer), then give its full path here.")
        source = _ask("      Path to the CA .cer/.pem (Enter cancels): ").strip('"')
        if not source:
            return
        if not os.path.isfile(source):
            print("      No file at that path.", file=sys.stderr)
            return
        try:
            dest = install_ca_file(fqdn, source)
        except (CaPinError, FilePermError, OSError) as exc:
            print_error("E06", f"CA file not installed: {exc}", "Export the Controller CA certificate (not a leaf or a key).")
            return
        print(f"      Installed {dest}.")

    # ----- test login

    def effective(self, number: int, col: Dict[str, Any]) -> Dict[str, Any]:
        """The values a tool would use for this collective: its own, else Global. Same rule as the loader."""
        eff: Dict[str, Any] = {"index": str(number), "fqdn": str(col.get("fqdn") or "").strip(),
                               "agip": str(col.get("agip") or "").strip()}
        from core.prompts import resolve_field

        for key in FIELD_KEYS:
            # The tools' own rule (collective value, else global), so test login
            # and a tool run always use the same value.
            eff[key] = resolve_field(col, self.doc, key)
        own_ntp = col.get("ntp_servers")
        eff["ntp_servers"] = own_ntp if isinstance(own_ntp, list) and own_ntp else (self.doc.get("ntp_servers") or [])
        return eff

    def test_login(self, number: int, col: Dict[str, Any]) -> bool:
        """API login and SSH to the Controller with the values in the editor (saved or not). Prints the result; never a secret.

        Uses the tools' own login and SSH code, so the CA file, CNSA_STRICT and
        host-key rules are exactly the same. An unknown SSH host key is offered
        for saving the same way a tool run does.
        """
        eff = self.effective(number, col)
        fqdn = eff["fqdn"]
        print(f"\n      Test login, collective {number} ({clean_for_terminal(fqdn)})")
        api_ok = self._test_api(eff)
        ssh_ok = self._test_ssh(number, eff)
        word = {True: good("OK"), False: bad("FAILED")}
        print(f"      Result: API {word[api_ok]}, SSH {word[ssh_ok]}.")
        return api_ok and ssh_ok

    def _test_api(self, eff: Dict[str, Any]) -> bool:
        """POST /admin/login and log out again. Also checks a SHA384 NTP key against the Controller's API version."""
        if not (eff["api_username"] and eff["api_password"]):
            print_error("E02", "API test skipped: API username or password is not set.")
            return False
        try:
            from api.appgate import AppGateClient

            client = AppGateClient(eff["fqdn"], fallback_ip=eff["agip"])
            client.login(eff["api_username"], eff["api_password"])
        except HaltError:
            return False
        except Exception as exc:  # noqa: BLE001 - one failed test must not end the editor
            text = str(exc)
            if "No CA file" in text or "not a CA" in text or "Could not verify permissions" in text:
                print_error("E06", f"API test: {exc}", "Use 4) Controller CA file on this collective to install it.")
            else:
                print_error("E02", f"API test: {exc}", "Check the API username and password, and port 8443 /admin.")
            return False
        print(f"      API login OK (peer API v{client.api_version}).")
        rights_ok = self._report_rights(client)
        try:
            peer = int(str(client.api_version or "0"))
        except ValueError:
            peer = 0
        for row in eff["ntp_servers"]:
            if isinstance(row, dict) and canonical_ntp_key_type(row.get("keyType")) == "SHA384" and peer and peer < NTP_SHA384_MIN_PEER:
                print(f"      WARNING: NTP server {clean_for_terminal(str(row.get('hostname')))} uses SHA384, "
                      f"but this Controller is v{peer}; menu 5 will refuse it. Use SHA512.", file=sys.stderr)
        try:
            client.logout()
        except Exception:  # noqa: BLE001 - logout is best effort
            pass
        return rights_ok

    @staticmethod
    def _report_rights(client: Any) -> bool:
        """Print each admin right the tools need (README "API Admin Role"). False when one is known to be missing.

        A right that could not be checked is shown but does not fail the test:
        an older Controller may not list privileges or have every endpoint.
        """
        try:
            rights = client.check_rights()
        except Exception as exc:  # noqa: BLE001 - the login itself already worked
            print(f"      Admin rights: could not check ({type(exc).__name__}).", file=sys.stderr)
            return True
        all_ok = True
        print("      Admin rights the tools need:")
        for item in rights:
            # Padded before coloring so the right names stay in one column.
            mark = {True: good("OK     "), False: bad("MISSING"), None: caution("?      ")}[item["ok"]]
            note = f"  {item['note']}" if item["note"] else ""
            print(f"        {mark} {item['right']}{note}")
            if item["ok"] is False:
                all_ok = False
        try:
            extra = client.extra_privileges()
        except Exception:  # noqa: BLE001 - advisory only; the rights above are the test
            extra = []
        if extra:
            # Advisory, not a failure: the tools still work, but a leaked API
            # password would carry these rights too (least privilege).
            shown = ", ".join(extra[:8]) + (f", +{len(extra) - 8} more" if len(extra) > 8 else "")
            print(f"        {caution('EXTRA  ')} Rights the tools do not use: {shown}")
            print("                Remove them from this user's Admin Role (see the README's API Admin Role table).")
        if not all_ok:
            print_error(
                "E02",
                "API user is missing an admin right the tools need.",
                "Admin Role: View + Edit on Appliance (menus 1, 5, 6), Check Status on Appliance (7.0: appliance health), "
                "View on Site, View on Client Profile (portals).",
            )
        return all_ok

    def _test_ssh(self, number: int, eff: Dict[str, Any]) -> bool:
        """Settle the Controller's SSH address and host key (asking to store a new key), then log in and run `id -un`."""
        if not (eff["ssh_username"] and eff["ssh_password"]):
            print_error("E07", "SSH test skipped: SSH username or password is not set.")
            return False
        try:
            from core.inventory import STATUS_FAILED, Target
            from ssh.client import SSHSession, prime_target_host_keys

            target = Target(
                appliance_id=f"menu-s-{number}",
                hostname=eff["fqdn"],
                ssh_fqdn=eff["fqdn"],
                ssh_ip=eff["agip"],
                collective=number,
                collective_fqdn=eff["fqdn"],
                collective_ip=eff["agip"],
                functions=["controller"],
            )
            prime_target_host_keys([target], [eff])
            if target.status == STATUS_FAILED:
                print_error(target.code or "E07", f"SSH test: {target.error}")
                return False
            user = SSHSession(eff["ssh_username"], eff["ssh_password"]).check_login(target)
        except HaltError:
            return False
        except Exception as exc:  # noqa: BLE001 - one failed test must not end the editor
            print_error("E07", f"SSH test: {exc}", "Check the SSH username and password, port 22, and SSHBRUTE on the Controller.")
            return False
        print(f"      SSH login OK as {clean_for_terminal(user) or eff['ssh_username']}.")
        return True

    # ----- review, save, quit

    def review(self) -> None:
        """Print every change since the file was opened."""
        lines = self.changes()
        print("\n  Changes not saved yet:" if lines else "\n  No changes.")
        for line in lines:
            # Indented tree: the line's own leading spaces show its level.
            print(f"    {_color_change(line)}")

    def save(self) -> bool:
        """Show every change, confirm, then back up and write. True when the file was written.

        Stops without writing when credentials.json changed on disk since menu C
        opened it, so an edit made in another program is never overwritten.
        """
        lines = self.changes()
        if not lines:
            print("      No changes to save.")
            return False
        if not [c for _i, c in self._rows()]:
            print("      WARNING: no collectives yet. Every tool needs at least one Controller.", file=sys.stderr)
        self.review()
        if not prompt_yes(f"\n      Save these changes to {CREDENTIALS_FILENAME}? [y/N]: "):
            print("      Not saved.")
            return False
        if file_digest(self.path) != self.digest:
            print_error("E24", f"{CREDENTIALS_FILENAME} changed on disk since menu C opened it. Nothing was written.",
                        "Reopen menu C to edit the current file.")
            raise EditorError("changed on disk")
        try:
            backup = backup_file(self.path, BACKUP_FOLDER, CREDENTIALS_BACKUP_KEEP) if self.digest else ""
            write_document(self.path, self.doc)
        except (OSError, FilePermError) as exc:
            print_error("E24", f"Could not save {CREDENTIALS_FILENAME}: {exc}",
                        "The old file is unchanged. Check permissions on the project folder.")
            return False
        if backup:
            print(f"      Previous file kept as {os.path.relpath(backup, REPO_ROOT)}.")
        print(f"      Saved {self.path}.")
        self.saved = True
        return True

    def run(self) -> bool:
        """Top menu loop. True when a save happened (main.py then returns to the main menu).

        Ctrl+C anywhere returns here and asks before discarding, so a stray
        Ctrl+C in a sub-page never loses the edits.
        """
        if self.renamed:
            print("      Old layout updated on save (shown in Review): " + "; ".join(self.renamed))
        while True:
            try:
                pending = change_count(self.changes())
                print("\n  Set up credentials" + (caution(f"  ({pending} unsaved change(s))") if pending else ""))
                print("   1) Global defaults")
                print("   2) Collectives")
                print("   V) Review changes   S) Save   Q) Quit")
                choice = _pick("Select 1, 2, V, S or Q: ", ["1", "2", "v", "s", "q"])
                if choice == "1":
                    self.fields_page(self.doc, "Global defaults", collective=False)
                elif choice == "2":
                    self.collectives_page()
                elif choice == "v":
                    self.review()
                elif choice == "s":
                    if self.save():
                        return True
                elif choice == "q":
                    if not self.changes() or prompt_yes("      Discard your unsaved changes? [y/N]: "):
                        return False
            except _SavedEditor:
                # S on a sub-page saved the file: menu C is done.
                return True
            except _QuitEditor:
                # Q on a sub-page: the same question as Q here; No returns to this menu.
                if not self.changes() or prompt_yes("      Discard your unsaved changes and leave menu C? [y/N]: "):
                    return False
            except KeyboardInterrupt:
                print()
                if not self.changes():
                    return False
                try:
                    if prompt_yes("      Discard your unsaved changes and leave menu C? [y/N]: "):
                        return False
                except KeyboardInterrupt:
                    return False


def main() -> bool:
    """Menu C entry. True after a save (main.py forgets cached Controller and box answers, then shows the menu)."""
    if DEBUG:
        # Paths and counts only: never a value from the file.
        print(f"      DEBUG creds editor: file={CREDENTIALS_PATH} exists={os.path.isfile(CREDENTIALS_PATH)}", file=sys.stderr)
    try:
        editor = CredentialsEditor(CREDENTIALS_PATH)
    except EditorError as exc:
        print_error("E24", str(exc), "Fix the file in a text editor, or move it aside to start a new one.")
        return False
    if editor.digest is None:
        print(f"      No {CREDENTIALS_FILENAME} yet; a new one will be created when you save.")
    else:
        try:
            require_private_file(editor.path)
        except (FilePermError, OSError):
            print(f"      WARNING: {CREDENTIALS_FILENAME} can be read by other users. Saving makes it owner-only.",
                  file=sys.stderr)
    try:
        saved = editor.run()
    except EditorError:
        return False
    if saved:
        # Every tool reads credentials.json when it starts, so the next run uses it.
        print("      Back to the main menu; the next tool run uses the saved file.")
    return saved


if __name__ == "__main__":
    main()
