"""Dotted field paths in an appliance document, where a key may itself contain a dot.

The backup writer (core.reports) and the rollback (api.appgate) both name
fields as dot paths such as "snmpServer.snmpd.conf". "snmpd.conf" is one key,
so splitting at every dot looks for snmpServer -> snmpd -> conf and finds
nothing. The two places once had their own walkers and disagreed: the backup
found the field, the rollback silently missed it and still reported
"rolled back". Both now use this one rule.
"""
import copy
from typing import Any, List, Optional

_MISSING = object()


def doc_path_keys(doc: Any, path: str) -> Optional[List[str]]:
    """The keys from doc down to the field path names, or None when it is not there.

    At each level the whole remaining path is tried as one key first, then the
    part before the first dot, so "snmpServer.snmpd.conf" resolves to
    ["snmpServer", "snmpd.conf"].
    """
    if not isinstance(doc, dict) or not path:
        return None
    if path in doc:
        return [path]
    head, _, rest = path.partition(".")
    if rest and head in doc:
        sub = doc_path_keys(doc[head], rest)
        if sub is not None:
            return [head] + sub
    return None


def doc_path_get(doc: Any, path: str, default: Any = _MISSING) -> Any:
    """The value at path, or default (a private marker when not given) when it is not there."""
    keys = doc_path_keys(doc, path)
    if keys is None:
        return default
    cur = doc
    for key in keys:
        cur = cur[key]
    return cur


def doc_path_set(doc: dict, keys: List[str], value: Any) -> None:
    """Put a deep copy of value at keys, creating (or replacing non-object) parents on the way."""
    cur = doc
    for key in keys[:-1]:
        if not isinstance(cur.get(key), dict):
            cur[key] = {}
        cur = cur[key]
    cur[keys[-1]] = copy.deepcopy(value)


def is_missing(value: Any) -> bool:
    """True for doc_path_get's "not there" marker."""
    return value is _MISSING
