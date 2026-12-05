"""SNMP configuration model for menu 1, menu 2 and menu C: users, views, system info, extra lines.

One place for the rules, so menu C (as each value is typed), the load (before
any login) and the snmpd.conf builder (before the PUT) cannot disagree about
what is allowed. Nothing here talks to a box or the Controller.

credentials.json keys (global, or on a collectives[] row; a collective that
sets a key uses only its own value):
  snmp_users        list of users: name, auth, priv, access (ro|rw), level
                    (priv|auth|noauth), auth_protocol, priv_protocol, oids
  snmp_system       sysLocation / sysContact / sysName / sysDescr templates
  snmp_extra_lines  other snmpd.conf lines, checked against a block list
"""
import re
import string
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import config
from config import SNMP_AUTH_PROTOCOL, SNMP_NAME_RE, SNMP_PRIV_PROTOCOL
from core.checks import has_control_chars, is_control_char

# System group: the default walk target, and the subtree a view should include
# for sysName / sysUpTime to stay readable.
SYSTEM_OID = "1.3.6.1.2.1.1"

# Auth protocols. key: canonical name. hash: hashlib name for RFC 3414
# localization. bytes: localized key length. create: createUser token (the
# SHA512 spelling is what the AppGate snmpd accepted live). conf: Net-SNMP
# snmp.conf spelling for the walk. pysnmp: (object name, OID fallback).
# weak: MD5 / SHA-1, allowed only in LAB_MODE.
AUTH_PROTOCOLS: Dict[str, Dict[str, Any]] = {
    "SHA512": {"hash": "sha512", "bytes": 64, "create": "SHA512", "conf": "SHA-512",
               "pysnmp": ("usmHMAC384SHA512AuthProtocol", (1, 3, 6, 1, 6, 3, 10, 1, 1, 7)), "weak": False},
    "SHA384": {"hash": "sha384", "bytes": 48, "create": "SHA384", "conf": "SHA-384",
               "pysnmp": ("usmHMAC256SHA384AuthProtocol", (1, 3, 6, 1, 6, 3, 10, 1, 1, 6)), "weak": False},
    "SHA256": {"hash": "sha256", "bytes": 32, "create": "SHA256", "conf": "SHA-256",
               "pysnmp": ("usmHMAC192SHA256AuthProtocol", (1, 3, 6, 1, 6, 3, 10, 1, 1, 5)), "weak": False},
    "SHA224": {"hash": "sha224", "bytes": 28, "create": "SHA224", "conf": "SHA-224",
               "pysnmp": ("usmHMAC128SHA224AuthProtocol", (1, 3, 6, 1, 6, 3, 10, 1, 1, 4)), "weak": False},
    "SHA": {"hash": "sha1", "bytes": 20, "create": "SHA", "conf": "SHA",
            "pysnmp": ("usmHMACSHAAuthProtocol", (1, 3, 6, 1, 6, 3, 10, 1, 1, 3)), "weak": True},
    "MD5": {"hash": "md5", "bytes": 16, "create": "MD5", "conf": "MD5",
            "pysnmp": ("usmHMACMD5AuthProtocol", (1, 3, 6, 1, 6, 3, 10, 1, 1, 2)), "weak": True},
}

# Privacy protocols. bytes: how much of the localized key the cipher uses
# (DES: 8 key + 8 pre-IV). The AES-192/256 objects are the ones the toolkit has
# always walked with (the AppGate snmpd agreed with them live).
PRIV_PROTOCOLS: Dict[str, Dict[str, Any]] = {
    "AES256": {"bytes": 32, "create": "AES256", "conf": "AES256",
               "pysnmp": ("usmAesCfb256Protocol", (1, 3, 6, 1, 4, 1, 9, 12, 6, 1, 102)), "weak": False},
    "AES192": {"bytes": 24, "create": "AES192", "conf": "AES192",
               "pysnmp": ("usmAesCfb192Protocol", (1, 3, 6, 1, 4, 1, 9, 12, 6, 1, 101)), "weak": False},
    "AES128": {"bytes": 16, "create": "AES", "conf": "AES",
               "pysnmp": ("usmAesCfb128Protocol", (1, 3, 6, 1, 6, 3, 10, 1, 2, 4)), "weak": False},
    "DES": {"bytes": 16, "create": "DES", "conf": "DES",
            "pysnmp": ("usmDESPrivProtocol", (1, 3, 6, 1, 6, 3, 10, 1, 2, 2)), "weak": True},
}

ACCESS_CHOICES = ("ro", "rw")
LEVEL_CHOICES = ("priv", "auth", "noauth")
SYSTEM_KEYS = ("sysLocation", "sysContact", "sysName", "sysDescr")
PLACEHOLDERS = ("hostname", "name", "collective", "site")
SYSTEM_VALUE_MAX = 255
EXTRA_LINE_MAX = 512
OID_MAX_ARCS = 128
# An OID sub-identifier is an unsigned 32-bit number (RFC 2578), so larger
# arcs are refused before they are written into snmpd.conf.
OID_ARC_MAX = 4294967295

# Extra-line directives that are never accepted: the toolkit writes these itself
# (a second copy would fight it), and these run programs or read other files on
# the box as root.
OWNED_DIRECTIVES = frozenset({
    "createuser", "deleteuser", "rouser", "rwuser", "view",
    "engineid", "engineidtype", "exactengineid", "oldengineid",
    "syslocation", "syscontact", "sysname", "sysdescr",
})
PROGRAM_DIRECTIVES = frozenset({
    "extend", "extendfix", "extend-sh", "exec", "execfix", "sh", "shfix",
    "pass", "pass_persist", "includefile", "includedir", "includesearch",
    # dlmod loads a shared library into snmpd, perl runs Perl code inside it:
    # both are code running as root on the box, like exec.
    "dlmod", "perl", "perlinitfile",
})
# Change the account snmpd runs as on the box: never from credentials.json.
AGENT_IDENTITY_DIRECTIVES = frozenset({"agentuser", "agentgroup"})
# v1/v2c communities and VACM lines that can grant write access: accepted only in
# LAB_MODE (DISA wants SNMPv3, read-only).
LAB_ONLY_DIRECTIVES = frozenset({
    "rocommunity", "rwcommunity", "rocommunity6", "rwcommunity6",
    "com2sec", "com2sec6", "com2secunix", "authcommunity", "trapcommunity",
    "trapsink", "trap2sink", "informsink",
    "authuser", "authgroup", "authaccess", "setaccess", "access", "group",
})


def _lab() -> bool:
    """LAB_MODE read when called, so menu S changes and tests apply without a reload of this module."""
    return bool(getattr(config, "LAB_MODE", False))


def _min_passphrase() -> int:
    """The SNMP passphrase floor config.py sets for the current LAB_MODE (15, or 8 in the lab)."""
    return int(getattr(config, "SNMP_MIN_PASSPHRASE_LEN", 15))


def _has_control(text: str) -> bool:
    """A control character in any snmpd.conf value would become a second directive on the box."""
    return has_control_chars(text)


def canonical_auth(value: Any) -> str:
    """'SHA-512', 'sha512', 'SHA_512' -> 'SHA512'; 'SHA1' -> 'SHA'. '' when unset; unknown text is returned upper-cased for the error."""
    text = re.sub(r"[\s_-]", "", str(value or "")).upper()
    if text == "SHA1":
        return "SHA"
    return text


def canonical_priv(value: Any) -> str:
    """'AES-256', 'aes256' -> 'AES256'; 'AES' -> 'AES128'."""
    text = re.sub(r"[\s_-]", "", str(value or "")).upper()
    if text == "AES":
        return "AES128"
    return text


def normalize_oid(value: Any) -> str:
    """A numeric OID without the leading dot ('.1.3.6.1.2.1.1' -> '1.3.6.1.2.1.1'). Raises ValueError otherwise.

    Names (IF-MIB) are not accepted: the operator chose numeric OIDs, so no MIB
    name table has to be kept in step with the boxes.
    """
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError("an OID must be text such as 1.3.6.1.2.1.1")
    text = str(value).strip()
    if text.startswith("."):
        text = text[1:]
    if not re.fullmatch(r"\d+(\.\d+)+", text) or not text.isascii():
        raise ValueError(f"{text[:40]!r} is not a numeric OID (for example 1.3.6.1.2.1.25)")
    arcs = text.split(".")
    if len(arcs) > OID_MAX_ARCS:
        raise ValueError(f"OID has more than {OID_MAX_ARCS} parts")
    # Digits are checked before int(): a part of thousands of digits would be a
    # slow conversion and a huge snmpd.conf line on boxes already changed.
    if any(len(a.lstrip("0")) > len(str(OID_ARC_MAX)) or int(a) > OID_ARC_MAX for a in arcs):
        raise ValueError(f"each OID part must be 0-{OID_ARC_MAX}")
    # Leading zeros are dropped so 1.03 and 1.3 are the same subtree.
    return ".".join(str(int(a)) for a in arcs)


def oid_covers(parent: str, child: str) -> bool:
    """True when child is parent or inside parent's subtree (1.3.6.1.2.1 covers 1.3.6.1.2.1.1)."""
    return child == parent or child.startswith(parent + ".")


@dataclass
class SnmpUser:
    """One SNMPv3 user as menu 1 writes it. auth/priv are passphrases: never print or report them."""
    name: str
    auth: str
    priv: str
    access: str = "ro"
    level: str = "priv"
    auth_protocol: str = ""
    priv_protocol: str = ""
    oids: List[str] = field(default_factory=list)

    @property
    def auth_name(self) -> str:
        """The auth protocol in use: the user's own, else config.py's."""
        return canonical_auth(self.auth_protocol) or canonical_auth(SNMP_AUTH_PROTOCOL)

    @property
    def priv_name(self) -> str:
        """The privacy protocol in use: the user's own, else config.py's."""
        return canonical_priv(self.priv_protocol) or canonical_priv(SNMP_PRIV_PROTOCOL)

    @property
    def auth_info(self) -> Dict[str, Any]:
        """Row of AUTH_PROTOCOLS for this user (validated at load)."""
        return AUTH_PROTOCOLS[self.auth_name]

    @property
    def priv_info(self) -> Dict[str, Any]:
        """Row of PRIV_PROTOCOLS for this user (validated at load)."""
        return PRIV_PROTOCOLS[self.priv_name]

    @property
    def view(self) -> str:
        """This user's view name in snmpd.conf. One view per user, so users never share or overwrite each other's."""
        return f"{self.name}_view"

    def walk_oid(self) -> str:
        """The subtree this user's walk reads: the system group when the view allows it, else the first listed OID."""
        if not self.oids or any(oid_covers(o, SYSTEM_OID) for o in self.oids):
            return SYSTEM_OID
        return self.oids[0]

    def misses_system(self) -> bool:
        """True when a view is set and does not include the system group (sysName, sysUpTime unreadable)."""
        return bool(self.oids) and not any(oid_covers(o, SYSTEM_OID) for o in self.oids)

    def __repr__(self) -> str:
        """Name and settings only: a repr in a traceback must not print the passphrases."""
        return (f"SnmpUser({self.name!r}, {self.access}/{self.level}, {self.auth_name}/{self.priv_name}, "
                f"oids={len(self.oids)})")


def protocol_errors(auth_protocol: Any, priv_protocol: Any, *, lab: Optional[bool] = None) -> List[str]:
    """Problems with one auth/priv pair (empty values mean config.py's defaults).

    MD5, SHA-1 and DES only in LAB_MODE. A hash whose key is shorter than the
    cipher's key (SHA-1 or MD5 with AES-192/256, SHA-224 with AES-256) needs a
    key-extension step that vendors do differently, so it is refused always.
    """
    lab = _lab() if lab is None else lab
    errors: List[str] = []
    auth = canonical_auth(auth_protocol) or canonical_auth(SNMP_AUTH_PROTOCOL)
    priv = canonical_priv(priv_protocol) or canonical_priv(SNMP_PRIV_PROTOCOL)
    a = AUTH_PROTOCOLS.get(auth)
    p = PRIV_PROTOCOLS.get(priv)
    if a is None:
        errors.append(f"auth_protocol {auth or '?'} is not one of {', '.join(AUTH_PROTOCOLS)}")
    elif a["weak"] and not lab:
        errors.append(f"auth_protocol {auth} is allowed only with LAB_MODE on (use SHA256, SHA384 or SHA512)")
    if p is None:
        errors.append(f"priv_protocol {priv or '?'} is not one of {', '.join(PRIV_PROTOCOLS)}")
    elif p["weak"] and not lab:
        errors.append(f"priv_protocol {priv} is allowed only with LAB_MODE on (use AES128 or AES256)")
    if a is not None and p is not None and a["bytes"] < p["bytes"]:
        errors.append(f"{auth} keys are too short for {priv} (needs a key extension that vendors do differently); "
                      "use a longer hash or a shorter cipher")
    return errors


def user_errors(raw: Any, *, lab: Optional[bool] = None) -> List[str]:
    """Problems with one snmp_users entry. Names the field, never the passphrase value."""
    lab = _lab() if lab is None else lab
    if not isinstance(raw, dict):
        return ["each snmp_users entry must be an object with name, auth and priv"]
    errors: List[str] = []
    name = raw.get("name")
    label = str(name) if isinstance(name, str) and name else "?"
    if not isinstance(name, str) or not re.fullmatch(SNMP_NAME_RE, name):
        errors.append("name must be 1-32 letters, digits, underscore, dot, or hyphen")
    for key in ("auth", "priv"):
        value = raw.get(key)
        if not isinstance(value, str) or not value:
            errors.append(f"{label}: {key} passphrase is missing")
            continue
        if len(value) < _min_passphrase():
            errors.append(f"{label}: {key} passphrase is shorter than {_min_passphrase()} characters")
        if any(ch.isspace() for ch in value) or has_control_chars(value):
            errors.append(f"{label}: {key} passphrase contains a space or a control character")
    if not lab and isinstance(raw.get("auth"), str) and raw.get("auth") and raw.get("auth") == raw.get("priv"):
        errors.append(f"{label}: auth and priv passphrases must differ (LAB_MODE off)")
    access = str(raw.get("access") or "ro").lower()
    if access not in ACCESS_CHOICES:
        errors.append(f"{label}: access must be ro or rw")
    elif access == "rw" and not lab:
        errors.append(f"{label}: access rw is allowed only with LAB_MODE on (DISA: read-only)")
    level = str(raw.get("level") or "priv").lower()
    if level not in LEVEL_CHOICES:
        errors.append(f"{label}: level must be priv, auth or noauth")
    elif level != "priv" and not lab:
        errors.append(f"{label}: level {level} is allowed only with LAB_MODE on (DISA: authPriv)")
    typed = True
    for key in ("auth_protocol", "priv_protocol"):
        value = raw.get(key)
        if value is not None and not isinstance(value, str):
            errors.append(f"{label}: {key} must be text")
            typed = False
    if typed:
        errors.extend(f"{label}: {e}" for e in protocol_errors(raw.get("auth_protocol"), raw.get("priv_protocol"), lab=lab))
    oids = raw.get("oids")
    if oids is not None and not isinstance(oids, list):
        errors.append(f"{label}: oids must be a list")
    else:
        for value in oids or []:
            try:
                normalize_oid(value)
            except ValueError as exc:
                errors.append(f"{label}: {exc}")
    return errors


def parse_users(value: Any, *, lab: Optional[bool] = None) -> List[SnmpUser]:
    """snmp_users as SnmpUser objects. Raises ValueError listing every problem (no passphrases in the text)."""
    if value is None or value == []:
        return []
    if not isinstance(value, list):
        raise ValueError("snmp_users must be a list of users")
    errors: List[str] = []
    users: List[SnmpUser] = []
    seen = set()
    for raw in value:
        problems = user_errors(raw, lab=lab)
        if problems:
            errors.extend(problems)
            continue
        name = raw["name"]
        if name.lower() in seen:
            errors.append(f"{name}: the same user name is listed twice")
            continue
        seen.add(name.lower())
        oids: List[str] = []
        for o in raw.get("oids") or []:
            norm = normalize_oid(o)
            if norm not in oids:
                oids.append(norm)
        users.append(SnmpUser(
            name=name, auth=raw["auth"], priv=raw["priv"],
            access=str(raw.get("access") or "ro").lower(), level=str(raw.get("level") or "priv").lower(),
            auth_protocol=canonical_auth(raw.get("auth_protocol")), priv_protocol=canonical_priv(raw.get("priv_protocol")),
            oids=oids,
        ))
    if errors:
        raise ValueError("; ".join(errors))
    return users


def system_value_error(key: str, value: Any) -> str:
    """Problem with one snmp_system value, or ''. Placeholders must be known; braces otherwise are refused."""
    if key not in SYSTEM_KEYS:
        return f"snmp_system key {key} is not one of {', '.join(SYSTEM_KEYS)}"
    if not isinstance(value, str):
        return f"{key} must be text"
    if _has_control(value):
        return f"{key} contains a control character"
    if len(value) > SYSTEM_VALUE_MAX:
        return f"{key} is longer than {SYSTEM_VALUE_MAX} characters"
    try:
        for _lit, name, spec, conv in string.Formatter().parse(value):
            if name is None:
                continue
            if name in PLACEHOLDERS and (spec or conv):
                # {hostname!r} or {hostname:>9}: the name is fine, the option is not.
                return f"{key}: placeholders take no format options (write {{{name}}} alone)"
            if name not in PLACEHOLDERS:
                return f"{key} uses {{{name}}}; the placeholders are {', '.join('{' + p + '}' for p in PLACEHOLDERS)}"
    except ValueError:
        return f"{key} has an unmatched {{ or }} (write {{{{ or }}}} for a literal brace)"
    return ""


def parse_system(value: Any) -> Dict[str, str]:
    """snmp_system as {key: template}. Empty values are dropped. Raises ValueError on a bad key or value."""
    if value is None or value == {}:
        return {}
    if not isinstance(value, dict):
        raise ValueError("snmp_system must be an object (sysLocation, sysContact, sysName, sysDescr)")
    out: Dict[str, str] = {}
    errors = []
    for key, val in value.items():
        if isinstance(val, str) and not val.strip():
            continue
        problem = system_value_error(str(key), val)
        if problem:
            errors.append(problem)
        else:
            out[str(key)] = val.strip()
    if errors:
        raise ValueError("; ".join(errors))
    return out


def render_system(system: Dict[str, str], context: Dict[str, str]) -> List[str]:
    """snmpd.conf lines for the system values, placeholders filled for one box (control characters removed from the filled text)."""
    safe = {p: "".join(ch for ch in str(context.get(p) or "") if not is_control_char(ch)) for p in PLACEHOLDERS}
    lines = []
    for key in SYSTEM_KEYS:
        if key in system:
            text = system[key].format_map(safe).strip()
            if text:
                lines.append(f"{key} {text}")
    return lines


def extra_line_error(line: Any, *, lab: Optional[bool] = None) -> str:
    """Problem with one snmp_extra_lines entry, or ''."""
    lab = _lab() if lab is None else lab
    if not isinstance(line, str):
        return "each extra line must be text"
    text = line.strip()
    if not text:
        return "an extra line is empty"
    if _has_control(text):
        return "an extra line contains a control character (one directive per line)"
    if len(text) > EXTRA_LINE_MAX:
        return f"an extra line is longer than {EXTRA_LINE_MAX} characters"
    directive = text.split()[0].lower()
    if directive.startswith("#"):
        return ""
    if directive in OWNED_DIRECTIVES:
        return f"{text.split()[0]} lines are written by the toolkit (users, views, system info); set them there"
    if directive in PROGRAM_DIRECTIVES:
        return f"{text.split()[0]} lines run programs, load code or read files on the box and are not accepted"
    if directive in AGENT_IDENTITY_DIRECTIVES:
        return f"{text.split()[0]} lines change the account snmpd runs as and are not accepted"
    if directive in LAB_ONLY_DIRECTIVES and not lab:
        return f"{text.split()[0]} lines (v1/v2c communities or VACM write access) are allowed only with LAB_MODE on"
    return ""


def parse_extra_lines(value: Any, *, lab: Optional[bool] = None) -> List[str]:
    """snmp_extra_lines as stripped lines (duplicates dropped). Raises ValueError naming the problem lines."""
    if value is None or value == []:
        return []
    if not isinstance(value, list):
        raise ValueError("snmp_extra_lines must be a list of lines")
    out: List[str] = []
    errors = []
    for i, line in enumerate(value, 1):
        problem = extra_line_error(line, lab=lab)
        if problem:
            errors.append(f"line {i}: {problem}")
        elif line.strip() not in out:
            out.append(line.strip())
    if errors:
        raise ValueError("; ".join(errors))
    return out


@dataclass
class SnmpConfig:
    """Everything menu 1 writes for one collective."""
    users: List[SnmpUser] = field(default_factory=list)
    system: Dict[str, str] = field(default_factory=dict)
    extra: List[str] = field(default_factory=list)


def _pick(col: dict, creds: dict, key: str, empty: Any) -> Any:
    """The collective's value when it sets one (non-empty), else the global one: the NTP and allowed-sources rule."""
    local = (col or {}).get(key)
    if local not in (None, "", [], {}):
        return local
    top = (creds or {}).get(key)
    return empty if top is None else top


def resolve_snmp(col: dict, creds: dict, *, lab: Optional[bool] = None) -> SnmpConfig:
    """One collective's SNMP configuration. Raises ValueError (every problem, no secrets) for the caller to halt with E21.

    A collective list with the "global" entry (core.overrides) adds to the
    global list: global users plus its own (an own user with a global user's
    name replaces it), global extra lines plus its own. Without it, a
    collective list replaces the global one.
    """
    from core.overrides import ROW_KEYS, merge_by_key, split_global

    errors = []
    cfg = SnmpConfig()
    try:
        cfg.system = parse_system(_pick(col, creds, "snmp_system", {}))
    except ValueError as exc:
        errors.append(f"snmp_system: {exc}")
    for attr, key, parser in (("users", "snmp_users", parse_users), ("extra", "snmp_extra_lines", parse_extra_lines)):
        own_raw = (col or {}).get(key)
        include, own = split_global(own_raw)
        _g, global_rows = split_global((creds or {}).get(key))
        try:
            if own_raw not in (None, "", [], {}) and not include:
                value = parser(own_raw, lab=lab)
            elif include:
                # Each side is checked on its own first, so a bad global list (not a
                # list at all, a duplicate name) stops with E21 here too; split_global
                # would read a non-list as empty and the collective would silently run
                # without the global entries. Then the raw rows are merged on the
                # shared key (core.overrides.ROW_KEYS, the one menu C shows) and the
                # merged list is checked once more.
                global_raw = (creds or {}).get(key)
                parser(global_rows if isinstance(global_raw, list) or global_raw is None else global_raw, lab=lab)
                parser(own, lab=lab)
                value = parser(merge_by_key(global_rows, own, ROW_KEYS[key]), lab=lab)
            else:
                value = parser(global_rows if isinstance((creds or {}).get(key), list) else (creds or {}).get(key), lab=lab)
            setattr(cfg, attr, value)
        except ValueError as exc:
            errors.append(f"{key}: {exc}")
    if errors:
        raise ValueError("; ".join(errors))
    return cfg


# ----- snmpd.conf lines

_VIEW_LINE = re.compile(r"^\s*view\s+(\S+)\s+included\s+\.?(\d+(?:\.\d+)*)\b", re.I)


def _directive(line: str) -> Tuple[str, List[str]]:
    """First word (lower case) and the words of one snmpd.conf line; Net-SNMP skips leading space."""
    words = line.strip().split()
    return (words[0].lower() if words else ""), words


def existing_view_oids(lines: Iterable[str], view: str) -> List[str]:
    """The included OIDs of one view already on the box, in file order, so Add can merge rather than drop them."""
    out: List[str] = []
    for line in lines:
        m = _VIEW_LINE.match(line)
        if m and m.group(1) == view:
            try:
                oid = normalize_oid(m.group(2))
            except ValueError:
                continue
            if oid not in out:
                out.append(oid)
    return out


def create_line(user: SnmpUser, auth_hex: str, priv_hex: str) -> str:
    """createUser with the localized keys (hex). The line holds key material: it is never printed or reported."""
    return (f"createUser {user.name} {user.auth_info['create']} -l 0x{auth_hex} "
            f"{user.priv_info['create']} -l 0x{priv_hex}")


def access_line(user: SnmpUser, with_view: bool) -> str:
    """rouser/rwuser with the minimum level and, when the user has a view, -V <view>."""
    verb = "rwuser" if user.access == "rw" else "rouser"
    return f"{verb} {user.name} {user.level}" + (f" -V {user.view}" if with_view else "")


def view_lines(user: SnmpUser, oids: Sequence[str]) -> List[str]:
    """One 'view <name>_view included .<oid>' line per OID."""
    return [f"view {user.view} included .{oid}" for oid in oids]


# snmpd.conf directives whose arguments are secrets (v1/v2c communities and the
# community-to-user mappings); only the directive word is shown.
SNMP_SECRET_DIRECTIVES = frozenset({"rocommunity", "rocommunity6", "rwcommunity", "rwcommunity6",
                                    "com2sec", "com2sec6", "com2secunix", "authcommunity"})


def redact_line(line: str) -> str:
    """A line safe to print or keep on disk: createUser keys and community strings hidden, the rest as is.

    The one rule for every place that shows an snmpd.conf line (menu C, the
    Replace preview, the Replace backup). Menu C used to print community lines
    whole while the backup already hid them.
    """
    directive, words = _directive(line)
    if directive == "createuser":
        return f"createUser {words[1] if len(words) > 1 else '?'} (keys hidden)"
    if directive in SNMP_SECRET_DIRECTIVES:
        return f"{line.strip().split()[0]} (community hidden)"
    return line.strip()


def _is_meaningful(line: str) -> bool:
    """A line that does something: not blank and not a comment."""
    text = line.strip()
    return bool(text) and not text.startswith("#")


def build_snmpd_conf(
    existing: str,
    cfg: SnmpConfig,
    keys: Dict[str, Tuple[str, str]],
    context: Dict[str, str],
    *,
    replace: bool,
    engine_line: str,
    drop_line: Optional[Any] = None,
) -> Tuple[List[str], List[str]]:
    """The new snmpd.conf lines for one box, and the meaningful lines of the old file that are gone.

    keys: localized (auth_hex, priv_hex) per user name; a user without keys gets
    no createUser line (preview). drop_line(line) -> bool removes other old
    lines in Add mode (engine pins, v1/v2c communities when configured).

    Add: the listed users' createUser/access/deleteUser lines and views are
    rebuilt (each view keeps the OIDs already on the box and gains the listed
    ones); system lines for keys that are set replace the old ones; every other
    line stays. Replace: only what cfg describes, plus engine_line.
    """
    old = existing.splitlines() if existing else []
    names = {u.name for u in cfg.users}
    views = {u.view for u in cfg.users}
    sys_keys = {k.lower() for k in cfg.system}
    new: List[str] = []
    if not replace:
        for line in old:
            directive, words = _directive(line)
            if directive in ("createuser", "rouser", "rwuser", "deleteuser") and len(words) > 1 and words[1] in names:
                continue
            if directive == "view" and len(words) > 1 and words[1] in views:
                continue
            if directive in sys_keys:
                continue
            if drop_line is not None and drop_line(line):
                continue
            if line.strip() in cfg.extra or line.strip() == engine_line:
                continue
            new.append(line)
    new.extend(render_system(cfg.system, context))
    for user in cfg.users:
        oids = [] if replace else existing_view_oids(old, user.view)
        for o in user.oids:
            if o not in oids:
                oids.append(o)
        new.extend(view_lines(user, oids))
        new.append(access_line(user, bool(oids)))
        if user.name in keys:
            new.append(create_line(user, *keys[user.name]))
    new.extend(cfg.extra)
    new.append(engine_line)
    kept = {line.strip() for line in new}
    removed = [line.strip() for line in old if _is_meaningful(line) and line.strip() not in kept]
    return new, removed
