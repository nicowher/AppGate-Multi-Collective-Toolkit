"""Input rules shared by the tools: IP and host names, allowed-source rows, exclude tokens.

Split out of core/utils.py so the checks the load, the prompts and the PUTs
share are in one small module.
"""
import ipaddress
import re
import unicodedata
from typing import Any, Dict

from config import APPLIANCE_LIST_MAX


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
        if any(ord(ch) < 32 or ord(ch) == 127 or unicodedata.category(ch) == "Cf" for ch in part):
            raise ValueError("Exclude token contains a control or format character.")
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
    address = format_scoped_ip(str(entry.get("address") or ""))
    host = address.split("%", 1)[0]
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
    """Keep a zone only on a link-local address. A global address must not carry one."""
    text = (raw or "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    host, sep, zone = text.partition("%")
    host, zone = host.strip(), zone.strip()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return text
    if ip.is_link_local and sep and zone:
        return f"{ip}%{zone}"
    return str(ip)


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
    """True if value is IPv4, IPv6 (optional brackets), or an FQDN."""
    text = (value or "").strip()
    if not text:
        return False
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return bool(_FQDN_RE.fullmatch(text))
