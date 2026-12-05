"""Menu C's change review: every difference since the file was opened, as an indented tree; secrets only set/changed/cleared."""
import re
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

from core.color import bad, caution, good
from core.utils import clean_for_terminal
from core.ntp_model import canonical_ntp_key_type
from core.snmp_model import redact_line
from core.overrides import split_global
from tools.credentials.rules import SECRET_KEYS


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


def _global_change(before: Any, after: Any, top: bool = False) -> List[str]:
    """One line when a list gained or lost the "global" entry (core.overrides), else nothing.

    top is the Global bucket: there the entry is invalid (the tools stop with
    E21), so it was never "included"; the line names it as invalid instead.
    """
    was, now = split_global(before)[0], split_global(after)[0]
    if was == now:
        return []
    if top:
        return ['added an invalid "global" entry' if now else 'removed the invalid "global" entry']
    return ["global entries: " + ("included (global list plus these)" if now else "no longer included")]


def _own_only(fn: Callable[[Any, Any], List[str]], top: bool = False) -> Callable[[Any, Any], List[str]]:
    """A list diff that first reports the "global" entry, then compares only the own rows.

    Without this the entry would read as a server, user or line added or
    removed.
    """
    def wrapped(before: Any, after: Any) -> List[str]:
        return _global_change(before, after, top) + fn(split_global(before)[1], split_global(after)[1])
    return wrapped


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


def _allow_changes(before: Any, after: Any, top: bool = False) -> List[str]:
    """Allowed-sources rows matched by type, slot and address/netmask/NIC: added and removed rows, one line each. top: the Global bucket (see _global_change)."""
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
            # The "global" entry is reported on its own line, never as a row.
            a_rows = [_allow_row_label(r) for r in split_global(a_val)[1]]
            b_rows = [_allow_row_label(r) for r in split_global(b_val)[1]]
            where = f"{clean_for_terminal(str(kind))} > {clean_for_terminal(str(slot))}"
            if b_val is not None and not isinstance(b_val, list) and a_val != b_val:
                lines.append(f"{where}: not a list ({type(b_val).__name__}); edit or delete it")
            lines += [f"{where}: {line}" for line in _global_change(a_val, b_val, top)]
            lines += [f"{where}: added {r}" for r in b_rows if r not in a_rows]
            lines += [f"{where}: removed {r}" for r in a_rows if r not in b_rows]
    return lines


def _snmp_user_label(row: Any) -> str:
    """A user for the review: its name (cleaned), or a placeholder for a malformed row."""
    if isinstance(row, dict):
        return clean_for_terminal(str(row.get("name") or "(no name)"))
    return "(not a user row)"


def _snmp_user_changes(before: Any, after: Any) -> List[str]:
    """SNMP users matched by name: added / removed / changed fields. Passphrases show only set / changed / cleared."""
    def by_name(rows: Any) -> Dict[str, Any]:
        return {_snmp_user_label(r): r for r in rows} if isinstance(rows, list) else {}

    old, new = by_name(before), by_name(after)
    lines: List[str] = []
    for name in list(new) + [n for n in old if n not in new]:
        a, b = old.get(name), new.get(name)
        if a is None:
            row = b if isinstance(b, dict) else {}
            oids = row.get("oids") if isinstance(row.get("oids"), list) else []
            # No OIDs means no view, so the user reads every MIB; "0 OID(s)"
            # read as "reads nothing", the opposite. Same words as the users page.
            view = f"{len(oids)} OID(s)" if oids else "no view (reads every MIB)"
            lines.append(f"{name}: added ({row.get('access') or 'ro'} {row.get('level') or 'priv'}, "
                         f"{view}, passphrases {'set' if row.get('auth') and row.get('priv') else 'missing'})")
        elif b is None:
            lines.append(f"{name}: removed")
        elif a != b:
            a = a if isinstance(a, dict) else {}
            b = b if isinstance(b, dict) else {}
            parts = [p for p in (
                _scalar_change(k, a.get(k), b.get(k), secret=k in ("auth", "priv"))
                for k in ("auth", "priv", "access", "level", "auth_protocol", "priv_protocol")
            ) if p]
            a_oids = a.get("oids") if isinstance(a.get("oids"), list) else []
            b_oids = b.get("oids") if isinstance(b.get("oids"), list) else []
            parts += [f"OID added .{clean_for_terminal(str(o)).lstrip('.')}" for o in b_oids if o not in a_oids]
            parts += [f"OID removed .{clean_for_terminal(str(o)).lstrip('.')}" for o in a_oids if o not in b_oids]
            if parts:
                lines.append(f"{name}: " + "; ".join(parts))
    return lines


def _snmp_system_changes(before: Any, after: Any) -> List[str]:
    """sysLocation / sysContact / sysName / sysDescr templates, one line per change."""
    a = before if isinstance(before, dict) else {}
    b = after if isinstance(after, dict) else {}
    return [line for line in (
        _scalar_change(str(k), a.get(k), b.get(k), secret=False, existed=k in a)
        for k in list(b) + [k for k in a if k not in b]
    ) if line]


def _snmp_extra_changes(before: Any, after: Any) -> List[str]:
    """Extra snmpd.conf lines added or removed."""
    a = [str(x) for x in before] if isinstance(before, list) else []
    b = [str(x) for x in after] if isinstance(after, list) else []
    # Compared in full, shown with community strings hidden (redact_line).
    return ([f"added {clean_for_terminal(redact_line(x))[:80]}" for x in b if x not in a]
            + [f"removed {clean_for_terminal(redact_line(x))[:80]}" for x in a if x not in b])


_SECTIONED = ("collectives", "ntp_servers", "allowed_sources", "snmp_users", "snmp_system", "snmp_extra_lines")


def _bucket_changes(before: Dict[str, Any], after: Dict[str, Any], indent: str, top: bool = False) -> List[str]:
    """One bucket (Global or a collective): its fields, then NTP servers and Allowed sources as sub-sections.

    top is True for the Global bucket, so a "global" entry there is reported as invalid, not as included.
    """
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
    ntp = _own_only(_ntp_changes, top)(before.get("ntp_servers"), after.get("ntp_servers"))
    if ntp:
        lines += [f"{indent}NTP servers:"] + [f"{indent}  {line}" for line in ntp]
    allow = _allow_changes(before.get("allowed_sources"), after.get("allowed_sources"), top)
    if allow:
        lines += [f"{indent}Allowed sources:"] + [f"{indent}  {line}" for line in allow]
    for title, fn, key in (("SNMP users", _own_only(_snmp_user_changes, top), "snmp_users"),
                           ("SNMP system info", _snmp_system_changes, "snmp_system"),
                           ("SNMP extra lines", _own_only(_snmp_extra_changes, top), "snmp_extra_lines")):
        found = fn(before.get(key), after.get(key))
        if found:
            lines += [f"{indent}{title}:"] + [f"{indent}  {line}" for line in found]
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
    glob = _bucket_changes(before, after, "  ", top=True)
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

