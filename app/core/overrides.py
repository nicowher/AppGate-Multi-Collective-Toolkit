"""Collective lists that add to the global list instead of replacing it: the "global" entry.

A collective's list normally replaces the global one (NTP servers, allowed
sources, SNMP users, SNMP extra lines). The text entry "global" anywhere in a
collective's list means "the global list, plus my own entries": for example
collective 2's snmp_users ["global", {C2only}] gives that collective's boxes
every global user and C2only. An own entry with the same key as a global one
(user name, NTP hostname, allowed-source row) wins.

Allowed sources is a map (type -> slot -> rows), so "global" goes in a slot's
row list. When any slot of a collective's map has it, the collective starts
from the whole global map: slots it does not name (or leaves empty) keep the
global rows, a slot with "global" gets global rows plus its own, and a slot
with rows but no "global" replaces just that slot. No "global" anywhere keeps the old rule (the collective's map
replaces the global one).

One module so menu 1, 2, 5 and 6, and menu C's views, apply the same rule.
"""
from typing import Any, Callable, Dict, List, Tuple

GLOBAL_MARKER = "global"


def is_marker(entry: Any) -> bool:
    """True for the "global" entry (any letter case, surrounding spaces ignored)."""
    return isinstance(entry, str) and entry.strip().lower() == GLOBAL_MARKER


def split_global(rows: Any) -> Tuple[bool, List[Any]]:
    """(has "global", the other entries) for a list; a non-list gives (False, [])."""
    if not isinstance(rows, list):
        return False, []
    return any(is_marker(r) for r in rows), [r for r in rows if not is_marker(r)]


def join_global(include: bool, rows: List[Any]) -> List[Any]:
    """A list to store: "global" first when included, then the own entries."""
    return ([GLOBAL_MARKER] if include else []) + list(rows)


def merge_by_key(global_rows: List[Any], own_rows: List[Any], key: Callable[[Any], Any]) -> List[Any]:
    """Global entries then own ones; own entries whose key matches a global one replace it in place.

    Every own entry with that key is kept (two NTP rows for one hostname both
    stay), as they would be without "global"; only the global entry goes.
    """
    own_by_key: Dict[Any, List[Any]] = {}
    for r in own_rows:
        own_by_key.setdefault(key(r), []).append(r)
    out: List[Any] = []
    used = set()
    for g in global_rows:
        k = key(g)
        if k in used:
            continue  # a second global entry with a key the own rows already replaced
        if k in own_by_key:
            out += own_by_key[k]
            used.add(k)
        else:
            out.append(g)
    out += [r for r in own_rows if key(r) not in used]
    return out


# How menu C shows a "global" entry on a Global page (where it is invalid).
GLOBAL_ROW_TEXT = '"global" (only for a collective\'s list; delete it)'

LIST_KEYS = ("snmp_users", "snmp_extra_lines", "ntp_servers")


def top_level_markers(doc: Any) -> List[str]:
    """Where the top level (the global defaults) holds "global": list names, and allowed_sources "type > slot".

    "global" means "the global list plus mine", so it only makes sense in a
    collective's list. On the global lists themselves it is a hand-edit
    mistake; the tools refuse the file (E21) and menu C lists it as a row
    to delete. Empty for anything that is not a dict.
    """
    if not isinstance(doc, dict):
        return []
    places = [key for key in LIST_KEYS if split_global(doc.get(key))[0]]
    allowed = doc.get("allowed_sources")
    if isinstance(allowed, dict):
        for kind, block in allowed.items():
            if isinstance(block, dict):
                places += [f"allowed_sources {kind} > {slot}" for slot, rows in block.items() if split_global(rows)[0]]
    return places


# ----- match keys: what "the same entry" means in each list (raw rows, as written in the file)


def ntp_key(row: Any) -> Any:
    """NTP server: hostname, any letter case (a bare string row is its hostname)."""
    if isinstance(row, dict):
        return str(row.get("hostname") or "").strip().lower()
    return str(row).strip().lower()


def snmp_user_key(row: Any) -> Any:
    """SNMP user: name, any letter case (snmpd user names are matched that way by the toolkit)."""
    return str(row.get("name") or "").strip().lower() if isinstance(row, dict) else repr(row)


def extra_line_key(row: Any) -> Any:
    """snmpd.conf extra line: its text without surrounding spaces (the parser strips them too)."""
    return str(row).strip()


def allow_row_key(row: Any) -> Any:
    """Allowed-sources row: address, prefix and NIC as menu 6 compares them; a bad row keys on its text."""
    from core.checks import normalize_allow_source  # lazy: core.checks must not depend on this module

    try:
        norm = normalize_allow_source(row)
    except ValueError:
        return repr(row)
    return (norm["address"], norm["netmask"], norm.get("nic") or "")


# One key per list, so the tools and menu C's "what the tools will use" agree.
ROW_KEYS: Dict[str, Callable[[Any], Any]] = {
    "ntp_servers": ntp_key,
    "snmp_users": snmp_user_key,
    "snmp_extra_lines": extra_line_key,
}


def marker_count(value: Any) -> int:
    """How many "global" entries a list, a slot block or a whole allowed_sources map holds.

    Menu C's Global pages count them as (invalid) rows, so the page that
    leads to the fix shows the same number as the list it opens.
    """
    if isinstance(value, list):
        return sum(1 for r in value if is_marker(r))
    if isinstance(value, dict):
        return sum(marker_count(v) for v in value.values())
    return 0


def has_global_slot(allowed: Any) -> bool:
    """True when any slot list of a collective's allowed_sources map holds "global"."""
    if not isinstance(allowed, dict):
        return False
    for block in allowed.values():
        if isinstance(block, dict) and any(split_global(rows)[0] for rows in block.values()):
            return True
    return False


def overlay_allowed(global_map: Any, own_map: Any, row_key: Callable[[Any], Any]) -> Dict[str, Any]:
    """The collective's allowed_sources on top of the global map (only used when has_global_slot(own_map))."""
    out: Dict[str, Any] = {}
    g = global_map if isinstance(global_map, dict) else {}
    for kind, block in g.items():
        if isinstance(block, dict):
            out[kind] = {slot: [r for r in rows if not is_marker(r)] if isinstance(rows, list) else rows
                         for slot, rows in block.items()}
    for kind, block in (own_map or {}).items():
        if not isinstance(block, dict):
            continue
        target = out.setdefault(kind, {})
        for slot, rows in block.items():
            include, own = split_global(rows)
            if include:
                base = target.get(slot) if isinstance(target.get(slot), list) else []
                target[slot] = merge_by_key(base, own, row_key)
            elif isinstance(rows, list) and not rows:
                # An empty slot (menu C leaves one after its last row is deleted)
                # counts as not named: it keeps the global rows instead of
                # silently dropping them for this collective.
                continue
            else:
                target[slot] = rows
    return out
