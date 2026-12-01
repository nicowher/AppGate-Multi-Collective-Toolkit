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
    """Global entries then own ones; an own entry whose key matches a global one replaces it in place."""
    own_keys = {key(r): r for r in own_rows}
    out: List[Any] = []
    used = set()
    for g in global_rows:
        k = key(g)
        if k in own_keys:
            out.append(own_keys[k])
            used.add(k)
        else:
            out.append(g)
    out += [r for r in own_rows if key(r) not in used]
    return out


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
