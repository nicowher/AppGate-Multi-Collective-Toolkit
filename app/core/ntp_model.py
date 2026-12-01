"""NTP server list rules for menu 5 and menu C: parsing, key settings, keyNo range.

One place for these rules, like core/snmp_model.py for SNMP, so the file load,
the typed prompt (core/prompts.py), menu C and the PUT (api/ntp.py) apply the
same checks. Nothing here talks to a box or the Controller.
"""
from typing import Any, Dict, List

from core.utils import halt
from core.checks import is_valid_host
from core.overrides import GLOBAL_MARKER, is_marker, merge_by_key, split_global


def canonical_ntp_key_type(raw: Any) -> str:
    """The spelling AppGate stores for an NTP keyType (sha-512 -> SHA512, SHA2 -> SHA256, SHA -> SHA1).

    The one normalizer for every NTP key check: load, prompt, PUT, the
    already-set test and the merge check. Six copies used to exist, and the
    one that skipped it made an already-set row look changed. An unknown type
    comes back stripped but unchanged, so the caller can refuse it by name.
    """
    import config as _config

    text = str(raw or "").strip()
    return _config.NTP_KEY_TYPE_MAP.get(text.replace("-", "").upper(), text)


def ntp_key_error(host: str, key_type: str, key_no: str, key: str) -> str:
    """Why one NTP row's key settings would be refused, or "" when they are fine.

    One rule set for the file load, the typed prompt and the PUT. Before, each
    place had part of it, so a file row with an unknown or weak keyType, or a key
    with no keyNo, was refused only during the live push, after earlier boxes
    were changed (and they were rolled back).
    - keyType must be a known type (SHA512, SHA384, SHA256, with or without a
      dash; SHA2 means SHA256). MD5 and SHA1 are refused unless LAB_MODE is on.
      SHA384 needs a v25 Controller; that is checked at PUT time, where the
      Controller's API version is known.
    - A key needs a keyType (unless LAB_MODE) and a keyNo, or chrony cannot use it.
    The key value itself is never part of the message.
    """
    import config as _config  # read at call time so a menu S change applies

    lab = bool(getattr(_config, "LAB_MODE", False))
    key_type = (key_type or "").strip()
    if key_type:
        mapped = canonical_ntp_key_type(key_type)
        if mapped not in set(_config.NTP_KEY_TYPE_MAP.values()):
            return f"NTP keyType {key_type!r} for {host} is not a known type (use SHA512, SHA384 or SHA256)"
        if str(mapped).upper() in _config.NTP_WEAK_KEY_TYPES and not lab:
            return f"NTP keyType {mapped} for {host} is not allowed (DISA/CNSA: use SHA512 or SHA384)"
    if key:
        if not key_type and not lab:
            return f"NTP key for {host} has no keyType (use SHA512 or SHA384)"
        if not (key_no or "").strip():
            return f"NTP key for {host} has no keyNo; chrony needs the key number"
    # print(f"DEBUG ntp key check: {host} type={key_type!r} keyNo={key_no!r} has_key={bool(key)}")
    return ""


def _reject_controls(label: str, text: str) -> str:
    """A newline in an NTP field can become a second chrony line."""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise ValueError(f"NTP {label} contains a control character")
    return text


# chrony key IDs are unsigned 32-bit and 0 is not a usable key.
NTP_KEY_NO_MAX = 4294967295


def ntp_key_no_ok(text: str) -> bool:
    """keyNo must be 1-4294967295. 0, a negative or a huge number would be refused by the Controller after the PUT."""
    value = (text or "").strip()
    return value.isascii() and value.isdigit() and 1 <= int(value) <= NTP_KEY_NO_MAX


def parse_ntp_servers(value: Any) -> List[Dict[str, str]]:
    """A bad row must stop the load with a halt. A traceback hides the row the operator has to fix."""
    try:
        return parse_ntp_servers_checked(value)
    except ValueError as exc:
        halt(
            "E12",
            str(exc),
            "Each ntp_servers entry must be a hostname or an object with hostname.",
        )


def parse_ntp_servers_checked(value: Any) -> List[Dict[str, str]]:
    """Raise on a bad row or a non-array so the caller can halt. Ignoring an object would look like no servers were set.

    The hostname must be an IP or FQDN and keyNo 1-4294967295. key and keyType
    must be text (a JSON list or number is refused, not turned into its printed
    form), and the key settings pass ntp_key_error, so a row the push would refuse
    stops the load here, before any box is changed.
    """
    # print(f"DEBUG ntp key fields: types={[(type(i.get('key')).__name__, type(i.get('keyType')).__name__) for i in value if isinstance(i, dict)] if isinstance(value, list) else []}")
    # print(f"DEBUG ntp rows: n={len(value) if isinstance(value, list) else type(value).__name__}")
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError("ntp_servers must be an array")
    out: List[Any] = []
    for item in value:
        if is_marker(item):
            # The "global" entry (core.overrides): kept so resolve_ntp_servers
            # can add the global list; never read as a server named "global".
            if GLOBAL_MARKER not in out:
                out.append(GLOBAL_MARKER)
            continue
        if isinstance(item, str):
            host = _reject_controls("hostname", item.strip())
            if not host:
                raise ValueError("NTP row is empty")
            if not is_valid_host(host):
                raise ValueError(f"NTP hostname is not an IP or FQDN: {host!r}")
            out.append({"hostname": host, "keyType": "", "keyNo": "", "key": ""})
            continue
        if not isinstance(item, dict):
            raise ValueError("NTP row must be a hostname or an object")
        host = _reject_controls("hostname", str(item.get("hostname") or "").strip())
        if not host:
            raise ValueError("NTP row is missing hostname")
        if not is_valid_host(host):
            raise ValueError(f"NTP hostname is not an IP or FQDN: {host!r}")
        kn = item.get("keyNo")
        # print(f"DEBUG ntp keyNo: {host} keyNo={kn!r}")
        if isinstance(kn, (bool, float, list, dict)):
            raise ValueError(f"NTP keyNo for {host} must be a whole number or text")
        key_no = "" if kn is None else _reject_controls("keyNo", str(kn).strip())
        if key_no and not ntp_key_no_ok(key_no):
            raise ValueError(f"NTP keyNo for {host} must be 1-{NTP_KEY_NO_MAX}")
        if key_no:
            key_no = str(int(key_no))  # 007 is key 7
        for field in ("keyType", "key"):
            if item.get(field) is not None and not isinstance(item.get(field), str):
                raise ValueError(f"NTP {field} for {host} must be text")
        key_type = _reject_controls("keyType", (item.get("keyType") or "").strip())
        key = _reject_controls("key", (item.get("key") or "").strip())
        problem = ntp_key_error(host, key_type, key_no, key)
        if problem:
            raise ValueError(problem)
        out.append({"hostname": host, "keyType": key_type, "keyNo": key_no, "key": key})
    return out


def resolve_ntp_servers(col: dict, creds: dict) -> List[Dict[str, str]]:
    """The NTP list a collective uses. Rows go through the same checks, and a bad row halts with E12.

    The collective's own list wins when it is non-empty; with the "global"
    entry (core.overrides) it is the global list plus its own, an own server
    with a global server's hostname replacing it. Otherwise the global list.
    """
    local = col.get("ntp_servers")
    _g, global_rows = split_global(parse_ntp_servers(creds.get("ntp_servers")))
    if isinstance(local, list) and local:
        include, own = split_global(parse_ntp_servers(local))
        if include:
            return merge_by_key(global_rows, own, lambda r: str(r.get("hostname") or "").lower())
        return own
    return global_rows
