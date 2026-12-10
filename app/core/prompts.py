"""Shared credential / Controller prompts used by more than one tool.

Lives in ``core/``. Step 0 for SNMP credentials and walk-inventory: turn
credentials.json into a numbered Controller list. `require_value` never exits on
bad input (re-prompt). `parse_collectives` prefers collectives[]; old
single-controller files still work. A duplicate FQDN halts: two rows with the
same name would log in twice and the later exclude number would not match
the row the operator sees.

``prepare_collectives`` inherits omitted keys from top-level, then prompts
only for gaps. If every collective already has a field, that field is not
asked globally (one collective with per-row secrets never sees "Global …").
Walk passes ``need_ssh=False``.
"""
import os
import re
import sys
from typing import Any, Dict, List, Optional

from config import (
    CREDENTIALS_FILENAME,
    DEBUG,
    LAB_MODE,
    STIG_PASSWORD_MIN_LEN,
)
from core.typeahead import getpass  # clears typed-ahead keys before the hidden prompt

from core.overrides import split_global
from core.ntp_model import NTP_KEY_NO_MAX, ntp_key_error, ntp_key_no_ok, parse_ntp_servers, resolve_ntp_servers
from core.utils import (
    REPO_ROOT,
    halt,
    prompt_choice,
    prompt_until_valid,
    prompt_yes,
    prompt_yes_answer,
)
from core.checks import SELECT_HELP, is_valid_host, select_rows

CREDENTIALS_PATH = os.path.join(REPO_ROOT, CREDENTIALS_FILENAME)

# Optional per-collective strings. Omitted/empty inherits top-level credentials.json.
COLLECTIVE_OPTIONAL_STR = (
    "ssh_username",
    "ssh_password",
    "ssh_password_new",
    "api_username",
    "api_password",
)

# SNMP settings a collectives[] row may set (core.snmp_model checks them). A row
# that sets one uses only its own value; otherwise the top-level one applies.
COLLECTIVE_SNMP_KEYS = ("snmp_users", "snmp_system", "snmp_extra_lines")


def require_value(
    creds: dict,
    field: str,
    prompt: str,
    sensitive: bool = False,
    required: bool = True,
    min_len: int = 0,
    pattern: Optional[str] = None,
    pattern_msg: str = "Invalid format. Try again.",
    validator=None,
    validator_msg: str = "Enter IPv4, IPv6, or an FQDN (e.g. host.example.com).",
) -> str:
    """Use credentials.json if valid; otherwise keep asking. Q or quit at a visible prompt cancels the tool."""
    return prompt_until_valid(
        creds,
        field,
        prompt,
        sensitive=sensitive,
        required=required,
        min_len=min_len,
        pattern=pattern,
        pattern_msg=pattern_msg,
        validator=validator,
        validator_msg=validator_msg,
    )


def _optional_str(item: dict, key: str) -> str:
    """A missing, null, list or object value reads as empty, so a malformed field inherits the top-level value instead of becoming its Python text."""
    val = item.get(key)
    if val is None or isinstance(val, (list, dict)):
        return ""
    if isinstance(val, (bool, float)):
        # str(True) is "True", which would be sent as a password or user name.
        halt(
            "E21",
            f"credentials.json collectives row: {key} is {type(val).__name__}, not text",
            "Write it as a quoted string.",
        )
    return str(val).strip()


def resolve_field(col: dict, creds: dict, key: str) -> str:
    """Collective override if set, else top-level credentials.json."""
    local = col.get(key)
    if isinstance(local, str) and local.strip():
        return local.strip()
    top = creds.get(key)
    if isinstance(top, str) and top.strip():
        return top.strip()
    return ""


def stig_password_errors(password: str) -> List[str]:
    """DISA/Ubuntu STIG-style rules (minlen 15, upper, lower, digit, special)."""
    pw = password or ""
    errors: List[str] = []
    if len(pw) < STIG_PASSWORD_MIN_LEN:
        errors.append(f"at least {STIG_PASSWORD_MIN_LEN} characters")
    if not re.search(r"[A-Z]", pw):
        errors.append("an uppercase letter")
    if not re.search(r"[a-z]", pw):
        errors.append("a lowercase letter")
    if not re.search(r"[0-9]", pw):
        errors.append("a digit")
    if not re.search(r"[^A-Za-z0-9]", pw):
        errors.append("a special character")
    return errors


def resolve_allowed_sources(col: dict, creds: dict) -> Dict[str, list]:
    """The allowed_sources map a collective uses. An empty row inherits the global map; a missing map stays empty so the tool halts before login.

    A collective map with the "global" entry in any slot (core.overrides)
    starts from the global map: slots it does not name keep the global rows, a
    slot with "global" gets the global rows plus its own (the same row is not
    listed twice), and a slot without it replaces only that slot. Without
    "global" anywhere the collective map replaces the global one, as before.
    A map with no rows at all inherits the global map, like a missing one.
    """
    from core.overrides import allow_row_key, has_global_slot, overlay_allowed

    local = col.get("allowed_sources")
    top = creds.get("allowed_sources")
    top = top if isinstance(top, dict) else {}
    if isinstance(local, dict) and local:
        if has_global_slot(local):
            return overlay_allowed(top, local, allow_row_key)
        if _has_own_rows(local):
            return local
        # A map left with no rows (menu C after deleting the last one, e.g.
        # {"all": {"ssh": []}}) inherits, as menu C says ("No rows here, so the
        # global map is used"). Treating it as the collective's own map gave
        # menu 6 nothing to apply and an E08 on every box.
        # print("DEBUG allow: collective map has no rows; using the global map")
    return top


def _has_own_rows(allowed: Dict[str, Any]) -> bool:
    """True when an allowed_sources map holds at least one row in any type's slot (the "global" entry is not a row)."""
    from core.overrides import split_global

    for block in allowed.values():
        if isinstance(block, dict):
            for rows in block.values():
                if isinstance(rows, list) and split_global(rows)[1]:
                    return True
    return False


def ensure_ntp_servers(col: dict, creds: dict) -> List[Dict[str, str]]:
    """NTP tool: inherit, or prompt until at least one hostname exists."""
    servers = resolve_ntp_servers(col, creds)
    if servers:
        col["ntp_servers"] = servers
        return servers
    print(
        f"      Collective {col.get('index', '?')} NTP servers "
        "(hostname required; keyType/keyNo/key optional):"
    )
    servers = []
    while True:
        host = input("      hostname (Q cancels): ").strip()
        if host.lower() in ("q", "quit"):
            # Before login nothing has been sent; Ctrl+C was the only way out.
            _cancel_before_login()
        if not host:
            if servers:
                break
            print("      At least one NTP hostname is required.", file=sys.stderr)
            continue
        if not is_valid_host(host):
            # Checked before the PUT. The chronyc verify step used to be the first check.
            print("      Enter an IP address or an FQDN (e.g. ntp.example.com).", file=sys.stderr)
            continue
        key_type = input("      keyType (SHA512, SHA384 or SHA256; empty if none): ").strip()
        type_problem = ntp_key_error(host, key_type, "", "")
        if type_problem:
            # Asked before keyNo and the key, so a bad type is not typed past.
            print(f"      {type_problem}.", file=sys.stderr)
            continue
        key_no = input("      keyNo (empty if none): ").strip()
        if key_no and not ntp_key_no_ok(key_no):
            print(f"      keyNo must be a whole number from 1 to {NTP_KEY_NO_MAX}.", file=sys.stderr)
            continue
        if key_no:
            key_no = str(int(key_no))
        key = ""
        if key_type:
            if not sys.stdin.isatty():
                raise RuntimeError("Password prompt requires a terminal")
            key = getpass("      key: ").strip()
            confirm = getpass("      key (confirm): ").strip()
            if key != confirm:
                print("      Keys did not match. Try again.", file=sys.stderr)
                continue
        row_problem = ntp_key_error(host, key_type, key_no, key)
        if row_problem:
            print(f"      {row_problem}. Enter this server again.", file=sys.stderr)
            continue
        servers.append(
            {
                "hostname": host,
                "keyType": key_type,
                "keyNo": key_no,
                "key": key,
            }
        )
        if not prompt_yes("      Add another NTP server? [y/N]: "):
            break
    col["ntp_servers"] = servers
    return servers


def _row_from_item(item: dict) -> Dict[str, Any]:
    """Normalize one collectives[] row, or a single-Controller file. Old admin_* keys map to api_* so older files still load.

    Why this is easy to misuse: a missing api_password falls through to the
    old admin_password key. It used to go through str(), so a JSON true, a
    decimal or a list became the password text and the prompt never asked. It
    now goes through _optional_str like every other field; the value is never printed.
    """
    row: Dict[str, Any] = {
        "fqdn": str(item.get("fqdn") or item.get("hostname") or "").strip(),
        "agip": str(item.get("agip") or "").strip(),
        "ntp_servers": parse_ntp_servers(item.get("ntp_servers")),
        "ssh_host_keys": item.get("ssh_host_keys", item.get("ssh_host_key")),
    }
    for key in COLLECTIVE_OPTIONAL_STR:
        row[key] = _optional_str(item, key)
    if not row.get("api_username"):
        row["api_username"] = _optional_str(item, "admin_username")
    if not row.get("api_password"):
        # print(f"DEBUG row: admin_password type={type(item.get('admin_password')).__name__}")
        # Same rule as every other row field: true/false or a decimal stops
        # with E21, a list or object reads as empty (inherit or prompt).
        row["api_password"] = _optional_str(item, "admin_password")
    src = item.get("allowed_sources")
    if isinstance(src, dict) and src:
        row["allowed_sources"] = src
    for key in COLLECTIVE_SNMP_KEYS:
        # Kept as written; core.snmp_model checks them when a tool needs SNMP.
        if item.get(key) not in (None, "", [], {}):
            row[key] = item[key]
    return row


def parse_collectives(creds: dict) -> List[Dict[str, Any]]:
    """Turn credentials into a numbered list of Controllers.

    Prefer collectives[]. Required: fqdn (prompted). agip optional but preferred
    for IP fallback. Extra keys (ssh_*, ssh_password_new, snmp_users,
    snmp_system, snmp_extra_lines) are kept if present; omitted keys inherit
    top-level via resolve_field (SNMP: core.snmp_model.resolve_snmp).
    allowed_sources on a collective row is copied (was dropped, which caused E19).
    """
    raw = creds.get("collectives")
    rows: List[Dict[str, Any]] = []
    if isinstance(raw, list) and raw:
        for pos, item in enumerate(raw, 1):
            if not isinstance(item, dict):
                # Skipping it shifted every later Controller's number, so menu C
                # (which counts every entry) and the tools disagreed and an
                # exclude number could skip the wrong Controller.
                # print(f"DEBUG collectives: entry {pos} is {type(item).__name__}")
                halt(
                    "E21",
                    f"credentials.json collectives entry {pos} is a JSON {type(item).__name__}, not an object",
                    "Each entry must be an object such as {\"fqdn\": \"ctrl.example.com\"}. Fix or remove that entry.",
                )
            rows.append(_row_from_item(item))
    else:
        rows.append(_row_from_item(creds))

    seen: Dict[str, int] = {}
    out: List[Dict[str, Any]] = []

    def _add(i: int, row: Dict[str, Any]) -> None:
        """Validate one collective row and ask for a missing FQDN, so a bad row stops here instead of failing at login."""
        fqdn = require_value(
            row,
            "fqdn",
            f"Collective {i} Controller FQDN",
            validator=is_valid_host,
            validator_msg="Enter the Controller admin FQDN (e.g. ctrl-a.example.com).",
        )
        agip = require_value(
            row,
            "agip",
            f"Collective {i} Controller IP (fallback)",
            required=False,
            validator=is_valid_host,
        )
        if not row.get("api_username"):
            row["api_username"] = (
                _optional_str(creds, "api_username") or _optional_str(creds, "admin_username")
            )
        if not row.get("api_password"):
            row["api_password"] = (
                _optional_str(creds, "api_password") or str(creds.get("admin_password") or "")
            )
        user = require_value(row, "api_username", f"Collective {i} API Username")
        label = f"{fqdn} - {agip}" if agip else fqdn
        password = require_value(
            row, "api_password", f"Collective {i} ({label}) API Password",
            sensitive=True,
        )
        key = fqdn.lower()
        if key in seen:
            halt(
                "E05",
                f"Collective {i} reuses FQDN {fqdn} (already index {seen[key]})",
                "Use a different Controller, or exclude the duplicate before adding.",
            )
        else:
            seen[key] = i
        entry: Dict[str, Any] = {
            "index": str(i),
            "fqdn": fqdn,
            "agip": agip,
            "api_username": user,
            "api_password": password,
            "ntp_servers": list(row.get("ntp_servers") or []),
        }
        for key in COLLECTIVE_OPTIONAL_STR:
            entry[key] = _optional_str(row, key)
        if isinstance(row.get("allowed_sources"), dict) and row["allowed_sources"]:
            entry["allowed_sources"] = row["allowed_sources"]
        for snmp_key in COLLECTIVE_SNMP_KEYS:
            if snmp_key in row:
                entry[snmp_key] = row[snmp_key]
        host_keys = row.get("ssh_host_keys")
        if host_keys is None:
            host_keys = row.get("ssh_host_key") or creds.get("ssh_host_keys") or creds.get("ssh_host_key")
        if host_keys:
            entry["ssh_host_keys"] = host_keys
        out.append(entry)

    from_file = os.path.isfile(CREDENTIALS_PATH) and any(
        (r.get("fqdn") or r.get("agip") or r.get("api_username")) for r in rows
    )
    # print(f"DEBUG collectives: from_file={from_file} rows={len(rows)}")
    if DEBUG:
        print(f"      DEBUG collectives: {len(rows)} row(s) from file={from_file}", file=sys.stderr)
    for i, row in enumerate(rows, 1):
        _add(i, row)

    first_ask = True
    while True:
        if first_ask and from_file:
            print(f"\n      Found {CREDENTIALS_FILENAME} with {len(out)} Controller(s):")
            for col in out:
                extra = f" - {col['agip']}" if col.get("agip") else ""
                print(f"        {col['index']}) {col['fqdn']}{extra}")
            out = _exclude_collectives(out)
            if not out:
                # Guard only: the prompt already refuses an answer that keeps nothing.
                halt(
                    "E05",
                    "Nothing left after excluding collectives",
                    "Press Enter to keep all Controllers, or skip fewer numbers/FQDNs.",
                )
            more_yes = _ask_add_another(
                "      Add another Controller besides those in the file? [y/N/Q]: "
            )
            first_ask = False
        else:
            more_yes = _ask_add_another("      Add another Controller? [y/N/Q]: ")
        if not more_yes:
            break
        used = set()
        for col in out:
            try:
                used.add(int(col.get("index") or 0))
            except (TypeError, ValueError):
                continue
        nxt = max(used or {0}) + 1
        while nxt in used:
            nxt += 1
        fqdn = _ask_added_fqdn(nxt)
        if not fqdn:
            # Enter dropped this Controller; ask "Add another" again.
            continue
        row = _row_from_item({})
        row["fqdn"] = fqdn
        _add(nxt, row)
    return out


def _cancel_before_login() -> None:
    """Q at a prompt before login: nothing has been done yet, so stop the tool quietly (same as the collectives prompt)."""
    print("      Cancelled.")
    raise SystemExit(0)


def _ask_add_another(prompt: str) -> bool:
    """y adds a Controller, Enter or N goes on, Q cancels the run.

    prompt_yes alone reads q as No, so an operator who typed q to stop got a
    login and a run instead.
    """
    raw = input(prompt)
    if raw.strip().lower() in ("q", "quit"):
        _cancel_before_login()
    # Control characters still cancel through prompt_yes's own rule.
    return prompt_yes_answer(raw)


def _ask_added_fqdn(i: int) -> str:
    """FQDN of a Controller added at the prompt. Enter drops it (""), Q cancels the run.

    The shared field prompt only repeats until a valid host is typed, which
    left Ctrl+C as the only way out of a Controller added by mistake.
    """
    while True:
        raw = input(f"Collective {i} Controller FQDN (Enter skips; Q cancels): ").strip()
        if not raw:
            print("      Not added.")
            return ""
        if raw.lower() in ("q", "quit"):
            _cancel_before_login()
        if is_valid_host(raw):
            # print(f"DEBUG collectives: added controller index={i}")
            return raw
        print("      Enter the Controller admin FQDN (e.g. ctrl-a.example.com).", file=sys.stderr)


def _exclude_collectives(cols: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Which collectives run: Enter keeps all, -1,3 skips, +2 runs only those (core.checks.select_rows).

    The same rules as the appliance prompt. A comma part that matches no
    collective is listed and the question is asked again, so a typo cannot
    leave a Controller in the run unnoticed; an answer that keeps none is
    asked again too.
    """
    if len(cols) < 2:
        return cols

    def _keys(col: Dict[str, Any]) -> set:
        """Every name an operator might type for this collective (index, FQDN, IP), so exclude accepts any of them."""
        keys = {
            str(col.get("index") or "").lower(),
            (col.get("fqdn") or "").lower(),
            (col.get("agip") or "").lower(),
        }
        keys.discard("")
        return keys

    keys = [_keys(c) for c in cols]
    print(f"      {SELECT_HELP} Numbers, ranges, FQDN or IP.")
    while True:
        raw = input("      Collectives (Enter for all; Q cancels): ").strip()
        if not raw:
            return cols
        if raw.lower() in ("q", "quit"):
            # Ctrl+C was the only way out; Q now cancels like the other prompts (nothing done yet).
            print("      Cancelled.")
            raise SystemExit(0)
        # print(f"DEBUG collectives: select raw={raw!r}")
        try:
            kept_idx, unmatched, only = select_rows(raw, keys)
        except ValueError as exc:
            print(f"      {exc}", file=sys.stderr)
            continue
        if unmatched:
            print(f"      No collective matches: {', '.join(unmatched)}. Enter the list again.", file=sys.stderr)
            continue
        if not kept_idx:
            print("      That leaves no collective to run. Enter the list again.", file=sys.stderr)
            continue
        break
    kept = [cols[i] for i in kept_idx]
    for i, col in enumerate(cols):
        if only and i in kept_idx:
            print(f"      Running collective {col.get('index')} {col.get('fqdn')}", flush=True)
        elif not only and i not in kept_idx:
            print(f"      Excluding collective {col.get('index')} {col.get('fqdn')}", flush=True)
    return kept


def require_collectives(collectives: List[Dict[str, Any]]) -> None:
    """Stop with E01 when credentials.json and the prompts gave no Controller.

    Every tool needs at least one; this used to be the same halt copied into
    six tools, and the copies' hints had started to differ.
    """
    if not collectives:
        halt("E01", "No collectives defined (collectives[] or agip)")


def collective_for_target(target: Any, collectives: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The credentials row that owns this appliance. Settings must come from that row, never another collective. A missing row is an error, not a default."""
    idx = int(getattr(target, "collective", 1) or 1)
    for col in collectives:
        try:
            if int(col.get("index") or 0) == idx:
                return col
        except (TypeError, ValueError):
            continue
    raise RuntimeError(f"No collective matching index {idx}")


def _prompt_cred_scope(count: int) -> str:
    """1=global 2=per-collective 3=global then override. Not used when 0–1 collectives."""
    if count < 2:
        return "global"
    print("\nCredential entry:")
    print("  1) Global (same for every collective)")
    print("  2) Per collective")
    print("  3) Global, then override selected collectives")
    # Shared choice prompt: a typo says "Choose 1, 2, 3 or Q." instead of a silent re-ask.
    choice = prompt_choice("Select 1, 2, 3, or Q: ", ("1", "2", "3", "q"))
    if choice == "q":
        _cancel_before_login()
    return {"1": "global", "2": "per", "3": "override"}[choice]


def _require_new_password(bucket: dict, label: str) -> str:
    """The new cz password for menu 4. It may equal the current one: menu 4 then
    changes only boxes that reject it (bringing stragglers in line). The STIG
    rules still apply outside LAB_MODE."""
    while True:
        value = require_value(
            bucket, "ssh_password_new", f"{label} New SSH Password", sensitive=True
        )
        if LAB_MODE:
            return value
        errs = stig_password_errors(value)
        if not errs:
            return value
        print(
            "      STIG password check failed (needs "
            + ", ".join(errs)
            + "). LAB_MODE=False.",
            file=sys.stderr,
        )
        bucket["ssh_password_new"] = ""


def _field_filled(bucket: dict, key: str, *, min_len: int = 0) -> bool:
    """A secret counts as present only when it meets the minimum length, so a too-short value is asked for again."""
    val = (bucket.get(key) or "").strip()
    return bool(val) and (not min_len or len(val) >= min_len)


def _secret_keys(*, need_ssh: bool, need_snmp: bool, need_new_password: bool) -> List[str]:
    """Secret fields this tool prompts for, so a tool never asks for secrets it does not use.

    SNMP users are not prompted: a list of users with their own passphrases
    and views is set in menu C. need_snmp only makes prepare_collectives load
    and check them (require_snmp_settings).
    """
    keys: List[str] = []
    if need_ssh:
        keys.extend(("ssh_username", "ssh_password"))
    if need_new_password:
        keys.append("ssh_password_new")
    return keys


def _col_secrets_ready(
    col: dict, *, need_ssh: bool, need_snmp: bool, need_new_password: bool
) -> bool:
    """Ready means the prompt can be skipped. Priv is required with auth so a missing passphrase is asked here, not at hash time."""
    if need_ssh and not (
        _field_filled(col, "ssh_username") and _field_filled(col, "ssh_password")
    ):
        return False
    if need_new_password:
        pw = (col.get("ssh_password_new") or "").strip()
        if not pw:
            # Equal to the current password is allowed (menu 4 then only fixes stragglers).
            return False
        if not LAB_MODE and stig_password_errors(pw):
            return False
    return True


def _global_skip_keys(
    collectives: List[Dict[str, Any]],
    *,
    need_ssh: bool,
    need_snmp: bool,
    need_new_password: bool,
) -> set:
    """Fields every collective already has. Those are not asked globally, so a global prompt never covers for per-row secrets that are already set."""
    skip = set()
    for key in _secret_keys(
        need_ssh=need_ssh, need_snmp=need_snmp, need_new_password=need_new_password
    ):
        if all(_field_filled(c, key) for c in collectives):
            skip.add(key)
    return skip


def _fill_secret_fields(
    bucket: dict,
    label: str,
    *,
    need_ssh: bool = True,
    need_snmp: bool,
    need_new_password: bool,
    skip: Optional[set] = None,
) -> None:
    """Prompt for the secrets missing from one bucket (global or one collective). Fields in skip are not asked."""
    skip = skip or set()
    if need_ssh:
        if "ssh_username" not in skip:
            bucket["ssh_username"] = require_value(
                bucket, "ssh_username", f"{label} SSH Username"
            )
        if "ssh_password" not in skip:
            bucket["ssh_password"] = require_value(
                bucket, "ssh_password", f"{label} SSH Password", sensitive=True
            )
    if need_new_password and "ssh_password_new" not in skip:
        bucket["ssh_password_new"] = _require_new_password(bucket, label)


def _copy_secret_fields(
    src: dict,
    dest: dict,
    *,
    need_ssh: bool = True,
    need_snmp: bool,
    need_new_password: bool,
    skip: Optional[set] = None,
) -> None:
    """A global answer fills gaps only. A row that already has the field keeps its own value."""
    skip = skip or set()
    for key in _secret_keys(
        need_ssh=need_ssh, need_snmp=need_snmp, need_new_password=need_new_password
    ):
        if key in skip:
            continue
        if (dest.get(key) or "").strip():
            continue
        dest[key] = src.get(key) or ""


def _clear_secret_fields(
    col: dict, *, need_ssh: bool = True, need_snmp: bool, need_new_password: bool
) -> None:
    """Blank one row's secrets when the operator chose to re-enter them for that collective, so the prompt that follows asks again instead of reusing the global values."""
    for key in _secret_keys(
        need_ssh=need_ssh, need_snmp=need_snmp, need_new_password=need_new_password
    ):
        col[key] = ""


def prepare_collectives(
    creds: dict,
    collectives: List[Dict[str, Any]],
    *,
    need_ssh: bool = True,
    need_snmp: bool = False,
    need_new_password: bool = False,
) -> List[Dict[str, Any]]:
    """Fill each collective's secrets, then check SNMP settings before any login.

    Values already in the file are not prompted for, so the prompt never checks
    them. The SNMP check runs here on every row instead, and stops the tool with
    E21 before step 1 rather than failing on the box later.
    """
    out = _prepare_collectives(
        creds,
        collectives,
        need_ssh=need_ssh,
        need_snmp=need_snmp,
        need_new_password=need_new_password,
    )
    if need_snmp:
        require_snmp_settings(creds, out)
    return out


def snmp_config(col: Dict[str, Any]) -> Any:
    """A collective's loaded SNMP configuration (core.snmp_model.SnmpConfig), set by require_snmp_settings; empty when not loaded.

    One accessor for menu 1 and menu 2, so both read the same object the
    loader checked.
    """
    from core.snmp_model import SnmpConfig

    return col.get("snmp") or SnmpConfig()


def require_snmp_settings(creds: dict, collectives: List[Dict[str, Any]]) -> None:
    """Load each collective's SNMP users, system info and extra lines into col["snmp"]; stop before login on a problem.

    E21 lists every bad value (field names only, never a passphrase). A
    collective with no SNMP users stops with E25: menu 1 and menu 2 have
    nothing to push or walk with, and a Replace would delete every user.
    """
    from core.snmp_model import resolve_snmp

    errors: List[str] = []
    missing: List[str] = []
    for col in collectives:
        label = f"collective {col.get('index', '?')} ({col.get('fqdn') or 'no FQDN'})"
        try:
            cfg = resolve_snmp(col, creds)
        except ValueError as exc:
            errors.append(f"{label}: {exc}")
            continue
        if not cfg.users:
            missing.append(label)
        col["snmp"] = cfg
    # print(f"DEBUG snmp settings: errors={len(errors)} missing={len(missing)}")
    if errors:
        halt("E21", "SNMP settings in credentials.json cannot be used", *errors)
    if missing:
        halt("E25", "No SNMP users for " + ", ".join(missing),
             "Add SNMP users in menu C (Global defaults or the collective).")


def _prepare_collectives(
    creds: dict,
    collectives: List[Dict[str, Any]],
    *,
    need_ssh: bool = True,
    need_snmp: bool = False,
    need_new_password: bool = False,
) -> List[Dict[str, Any]]:
    """SSH/SNMP/new-password: skip prompts when every collective already has the field.

    A global fill is skipped for a field only when every row already has it.
    A typed global value is copied only into rows that do not already have that field.
    """
    had_local_new = any((c.get("ssh_password_new") or "").strip() for c in collectives)
    global_new = (creds.get("ssh_password_new") or "").strip()
    # print(f"DEBUG prepare: n={len(collectives)} snmp={need_snmp} newpw={need_new_password} lab={LAB_MODE}")
    if need_new_password and global_new and not had_local_new:
        print(
            "WARNING: ssh_password_new is only set globally; "
            "every collective will use the same new cz password.",
            file=sys.stderr,
        )

    for col in collectives:
        for key in COLLECTIVE_OPTIONAL_STR:
            if not (col.get(key) or "").strip():
                inherited = resolve_field(col, creds, key)
                col[key] = inherited
        # Empty inherits the global list; a list with the "global" entry is
        # merged now, so no tool after this sees the bare "global" text.
        if not col.get("ntp_servers") or split_global(col["ntp_servers"])[0]:
            col["ntp_servers"] = resolve_ntp_servers(col, creds)

    flags = {
        "need_ssh": need_ssh,
        "need_snmp": need_snmp,
        "need_new_password": need_new_password,
    }
    if all(_col_secrets_ready(c, **flags) for c in collectives):
        # print(f"DEBUG prepare: skip prompts n={len(collectives)} ssh={need_ssh} snmp={need_snmp}")
        if DEBUG:
            print(
                f"      DEBUG prepare: every collective already has required secrets "
                f"(n={len(collectives)} ssh={need_ssh} snmp={need_snmp})",
                file=sys.stderr,
            )
        return collectives

    if len(collectives) < 2:
        _fill_secret_fields(
            collectives[0], f"Collective {collectives[0].get('index', '1')}", **flags
        )
        return collectives

    # Every needed field is already in every row: a row is "not ready" only
    # because a value fails a check (for example a new password below the STIG
    # rules). The scope question would then ask nothing; the tool checks the
    # value itself (menu 4 refuses a non-STIG new password before login).
    if set(_secret_keys(**flags)) <= _global_skip_keys(collectives, **flags):
        # print("DEBUG prepare: every field present; no scope question")
        return collectives

    scope = _prompt_cred_scope(len(collectives))
    # print(f"DEBUG prepare: scope={scope}")

    if scope == "per":
        for col in collectives:
            _fill_secret_fields(col, f"Collective {col.get('index', '?')}", **flags)
        return collectives

    skip = _global_skip_keys(collectives, **flags)
    _fill_secret_fields(creds, "Global", skip=skip, **flags)
    for col in collectives:
        _copy_secret_fields(creds, col, skip=skip, **flags)

    if scope == "override":
        known = set()
        for col in collectives:
            known.add(str(col.get("index") or "").lower())
            known.add((col.get("fqdn") or "").lower())
        known.discard("")
        while True:
            raw = input(
                "      Re-enter secrets for which collectives? "
                "(e.g. 1,3,4; Enter = all keep global; Q cancels): "
            ).strip()
            if raw.lower() in ("q", "quit"):
                # Q was read as a collective name and asked again; nothing is done yet.
                _cancel_before_login()
            tokens = {part.strip().lower() for part in raw.split(",") if part.strip()}
            # A token that names no collective was silently ignored, so a typo meant
            # nobody got new secrets. Ask again and name it.
            unknown = sorted(tokens - known)
            if not unknown:
                break
            print(f"      No collective {', '.join(unknown)}. Use a number or FQDN from the list.", file=sys.stderr)
        for col in collectives:
            keys = {
                str(col.get("index") or "").lower(),
                (col.get("fqdn") or "").lower(),
            }
            if not (tokens & keys):
                continue
            print(
                f"      Collective {col.get('index')} {col.get('fqdn')}: "
                "re-enter its secrets (others keep global).",
                flush=True,
            )
            _clear_secret_fields(col, **flags)
            _fill_secret_fields(
                col, f"Collective {col.get('index', '?')} only", **flags
            )
    return collectives


# The old private names, kept for one release so an outside script that imported
# them keeps working. The tools use parse_collectives and require_value.
_parse_collectives = parse_collectives
_require = require_value
