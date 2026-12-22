"""Input rules shared by the tools: IP and host names, allowed-source rows, exclude tokens, +/- row selection.

Split out of core/utils.py so the checks the load, the prompts and the PUTs
share are in one small module.
"""
import ipaddress
import re
import unicodedata
from typing import Any, Dict, List, Tuple

from config import APPLIANCE_LIST_MAX


def is_control_char(ch: str) -> bool:
    """One character the toolkit never accepts in a value or an answer.

    C0 controls (newline, tab, escape...), DEL, C1 controls (0x80-0x9F) and
    Unicode format characters such as a right-to-left mark or a zero-width
    joiner. The checks had drifted: menu C and the NTP/SNMP models rejected
    only C0 and DEL, the prompts also format characters, so a value saved in
    menu C could be refused at load or reach a box looking different from what
    the operator saw. Every check now calls this one.
    """
    code = ord(ch)
    return code < 32 or 0x7F <= code < 0xA0 or unicodedata.category(ch) == "Cf"


def has_control_chars(text: str) -> bool:
    """True when text holds any character is_control_char refuses."""
    return any(is_control_char(ch) for ch in text or "")


# Link-local zone: an interface name or number (eth0, ens192, 12). Linux caps an
# interface name at 15 characters. Python's address parser takes any zone text,
# so without this a zone could carry a newline, an escape sequence or a bidi mark.
_ZONE_RE = re.compile(r"[A-Za-z0-9._-]{1,15}")


def is_valid_zone(zone: str) -> bool:
    """True for a zone that is a plain interface name or number, at most 15 characters.

    The one zone rule for the host check, the allowed-sources row check and
    anything else that keeps a %zone. The parser alone accepted a zone with
    control or format characters, so a pasted or hand-edited value could pass
    the host check and then rewrite the console where it was printed.
    """
    return bool(_ZONE_RE.fullmatch(zone or ""))


# FQDN: labels of letters/digits/hyphen, at least one dot, TLD 2+ letters.
_FQDN_RE = re.compile(
    r"(?i)^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)


def expand_exclude_tokens(raw: str) -> set:
    """Comma-separated exclude tokens. ``1-10,12-20`` expands to those row numbers.

    A control character or a format character is rejected so a wrapped or reversed line cannot look like a range and stay one token. Both sides numeric expands. A name with a digit on only one side stays one
    token so it can be excluded. An empty side is still a bad range. The width
    check is last minus first, so a span of APPLIANCE_LIST_MAX is still accepted.
    """
    tokens = set()
    for part in raw.split(","):
        part = part.strip().lower()
        if not part:
            continue
        if has_control_chars(part):
            raise ValueError("Exclude token contains a control or format character.")
        # A number past 9 digits is no row or collective number; refuse it here
        # with a plain message (int() on thousands of digits raises Python's own).
        # print(f"DEBUG exclude: long number in part of {len(part)} chars")
        # Only a number or a number range; a name with digits (host12345678901) is a name.
        sides = [side.strip() for side in part.split("-", 1)]
        if all(side.isascii() and side.isdigit() for side in sides) and any(len(side.lstrip("0")) > 9 for side in sides):
            shown = part if len(part) <= 20 else part[:20] + "..."
            raise ValueError(f"{shown} is not a row number (too many digits).")
        if part.isascii() and part.isdigit():
            # Row and collective numbers compare as numbers, so 01 is row 1.
            tokens.add(str(int(part)))
            continue
        # print(f"DEBUG exclude: part={part!r}")
        if "-" in part:
            left, _, right = part.partition("-")
            left, right = left.strip(), right.strip()
            if (left.isdigit() and not right) or (right.isdigit() and not left):
                raise ValueError(
                    f"Exclude range {part!r} is incomplete. Use 1-3 or a single number."
                )
            if left.isdigit() and right.isdigit():
                start, end = int(left), int(right)
                if start > end:
                    start, end = end, start
                if end - start > APPLIANCE_LIST_MAX:
                    raise ValueError(
                        f"Exclude range {start}-{end} is wider than {APPLIANCE_LIST_MAX}."
                    )
                tokens.update(str(n) for n in range(start, end + 1))
                # print(f"DEBUG exclude: span={end - start}")
                continue
        tokens.add(part)
    # print(f"DEBUG exclude: raw={raw!r} tokens={sorted(tokens)[:20]!r} n={len(tokens)}")
    return tokens


SELECT_HELP = ("Enter runs all. -1,3 skips 1 and 3. +2,4 runs only 2 and 4. "
               "A sign applies until the next one: +1-5,7,-3 runs 1, 2, 4, 5 and 7.")


def select_rows(raw: str, row_keys: List[set]) -> Tuple[List[int], List[str], bool]:
    """The rows an answer at a collective or appliance prompt keeps: (kept indexes, unmatched parts, only-mode).

    Every comma part carries a sign: "-" skips, "+" runs only the rows it
    names. A sign applies to the parts after it until the next sign, so
    +1-5,7,-3 is 1-5 and 7, minus 3. The first part must have a sign: a bare
    1,3 used to mean exclude, and guessing either way could run the wrong
    boxes, so it is refused (ValueError) and asked again. With any "+" part
    only those rows start in the set; otherwise every row does. "-" parts are
    then removed. A part that matches no row is returned in unmatched so the
    caller asks again instead of ignoring a typo.
    """
    sign = ""
    include: set = set()
    exclude: set = set()
    unmatched: List[str] = []
    only = False
    all_keys = set().union(*row_keys) if row_keys else set()
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        if part[0] in "+-":
            sign, part = part[0], part[1:].strip()
            if not part:
                raise ValueError(f"'{sign}' needs a number, range or name after it (for example {sign}2 or {sign}1-3).")
        if not sign:
            raise ValueError("Start with - to skip or + to run only those (for example -1,3 or +2).")
        # print(f"DEBUG select: sign={sign!r} part={part!r}")
        tokens = expand_exclude_tokens(part)
        if sign == "+":
            only = True
        if not tokens & all_keys:
            unmatched.append(sign + part)
            continue
        (include if sign == "+" else exclude).update(tokens)
    if not sign:
        # Only commas or spaces: not the same as Enter, so ask rather than run on every box.
        raise ValueError("Nothing was entered. Press Enter for all, or list rows with - or +.")
    kept =[i for i, keys in enumerate(row_keys) if (not only or keys & include) and not keys & exclude]
    return kept, unmatched, only


def normalize_allow_source(entry: Any) -> Dict[str, Any]:
    """One check for the preview merge and the PUT. A bad nic must fail here so it is not sent.

    netmask must be a whole number or a string of digits. int() alone accepted a
    JSON true (1) and cut a decimal (2.4 -> 2), so a typo became a very wide prefix.
    """
    if not isinstance(entry, dict):
        raise ValueError("allowSources row must be an object")
    raw_mask = entry.get("netmask")
    # print(f"DEBUG allow: netmask type={type(raw_mask).__name__}")
    if isinstance(raw_mask, bool) or not (
        isinstance(raw_mask, int) or (isinstance(raw_mask, str) and raw_mask.strip().isdigit() and raw_mask.strip().isascii())
    ):
        raise ValueError("allowSources netmask must be a whole number (for example 24)")
    mask = int(str(raw_mask).strip())
    raw_address = str(entry.get("address") or "").strip()
    # The zone is checked as typed, before format_scoped_ip trims it: a zone of
    # only spaces or a newline was trimmed away and the row kept with no zone,
    # while the host check refused the same text. A zone is printed in the
    # menu 6 preview and sent in the PUT, so it must be a plain interface name.
    unbracketed = raw_address[1:-1] if raw_address.startswith("[") and raw_address.endswith("]") else raw_address
    _host_raw, sep, zone_raw = unbracketed.partition("%")
    # print(f"DEBUG allow: zone_ok={is_valid_zone(zone_raw) if sep else None}")
    if sep and not is_valid_zone(zone_raw):
        raise ValueError("allowSources address has an interface zone that is not a plain interface name")
    address = format_scoped_ip(raw_address)
    host, sep, zone = address.partition("%")
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError("allowSources address or netmask is invalid") from None
    ceiling = 32 if parsed.version == 4 else 128
    # Prefix 0 is allowed only on 0.0.0.0 or ::, the "any address" rows a box
    # can ship with. On any other address /0 is a typo (192.0.2.3/0 would open
    # the slot to everything), so it stays refused.
    # print(f"DEBUG allow: mask={mask} unspecified={parsed.is_unspecified}")
    if mask > ceiling or mask < 0 or (mask == 0 and not parsed.is_unspecified):
        raise ValueError(f"allowSources prefix {mask} is not allowed")
    out = {
        "address": address if parsed.is_link_local and "%" in address else str(parsed),
        "netmask": mask,
    }
    nic = str(entry.get("nic") or "").strip()
    if nic:
        # print(f"DEBUG allow: nic len={len(nic)}")
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", nic):
            raise ValueError("allowSources nic is not an interface name")
        out["nic"] = nic
    return out


def format_scoped_ip(raw: str) -> str:
    """Keep a zone only on a link-local address. A global address must not carry one.

    Formatting only: the zone text is kept as given. Operator input is checked
    first by is_valid_host or normalize_allow_source, which refuse a zone that
    is not a plain interface name (is_valid_zone). Addresses from the
    Controller go through controller_scoped_ip, which drops a zone that rule
    refuses.
    """
    text = (raw or "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    host, sep, zone = text.partition("%")
    host, zone = host.strip(), zone.strip()
    # print(f"DEBUG host: zone_len={len(zone)} controls={has_control_chars(zone)}")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return text
    if ip.is_link_local and sep and zone:
        return f"{ip}%{zone}"
    return str(ip)


def controller_scoped_ip(raw: str) -> str:
    """format_scoped_ip for an address the Controller sent: a zone that is not a plain interface name is dropped.

    The Controller's NIC list is not operator input, so it is not refused, but
    its zone used to be kept as given and printed raw on the SSH host-key
    line, where an escape sequence could rewrite the console. The bare
    address is kept; a link-local address without its zone simply fails to
    connect, like any other dead NIC address.
    """
    text = format_scoped_ip(raw)
    host, sep, zone = text.partition("%")
    if sep and not is_valid_zone(zone):
        # print("DEBUG host: dropped a Controller zone that is not an interface name")
        return host
    return text


def is_ip(value: str) -> bool:
    """True for an IPv4 or IPv6 address, with or without [brackets] or a link-local %zone.

    The one IP test for the toolkit. Separate copies disagreed on zones, so
    fe80::1%eth0 was an address in one module and a hostname in another.
    """
    text = (value or "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        ipaddress.ip_address(text.split("%", 1)[0])
        return True
    except ValueError:
        return False


def is_valid_host(value: str) -> bool:
    """True if value is IPv4, IPv6 (optional brackets), or an FQDN.

    A link-local %zone must be a plain interface name (is_valid_zone). Python's
    parser accepts any zone text, so a pasted NTP hostname or Controller
    address with an escape sequence or bidi mark in the zone used to pass here
    and was then printed and sent as typed.
    """
    text = (value or "").strip()
    # print(f"DEBUG host: len={len(text)} controls={has_control_chars(text)} scoped={'%' in text}")
    if not text:
        return False
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    _addr, sep, zone = text.partition("%")
    if sep and not is_valid_zone(zone):
        return False
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return bool(_FQDN_RE.fullmatch(text))


def allow_source_key(entry: Any) -> tuple:
    """Dedupe key of an allowed-sources row: (address, prefix, nic), after normalize_allow_source.

    The one key the menu 6 preview and the PUT both use. The preview used to
    compare the raw address and prefix while the PUT normalized them, so a
    zone, letter case or an unparsed address could be "already there" in one
    and new in the other. A row that does not parse is ("", -1, "").
    """
    try:
        row = normalize_allow_source(entry)
    except ValueError:
        return ("", -1, "")
    return (row["address"], int(row["netmask"]), row.get("nic") or "")

