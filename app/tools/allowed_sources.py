"""Allowed sources tool (menu 6).

  1/3  API login
  2/3  inventory / exclude, then the Add / Replace question (not a step of its own)
  3/3  GET/PUT existing allowSources arrays (no SSH)

JSON is per appliance type, then slot (ssh, spa, admin, https, ping, snmp).
Each slot is address/netmask/nic. Multi-function boxes merge per slot.
Host routes /32 and /128 matching this box's own IPs are dropped.
Replace: E20 if this workstation or ALLOW_SOURCES_PROTECTED would miss new SSH/Admin/SPA HTTPS CIDRs
(any prefix length); then two-step confirm (y, then YES) — confirm is not optional.
Add onto a slot that is empty today (open to any address) limits it to the new rows, so
that slot gets the same lockout check and two-step confirm; Add onto a slot with rows
only gains rows and keeps the plain y/N.
"""
import ipaddress
import os
import socket
import sys

_APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from config import (
    ALLOW_SOURCES_LOCKOUT_HTTPS,
    ALLOW_SOURCES_LOCKOUT_SSH,
    ALLOW_SOURCES_PROTECTED,
    ALLOW_SOURCES_PARENT_LABEL,
    ALLOW_SOURCES_SLOT_PARENT,
    ALLOW_SOURCES_WIDE_V4,
    ALLOW_SOURCES_WIDE_V6,
    DEBUG,
    SSH_PRIME_TIMEOUT,
    WRITE_RUN_REPORT,
    warn_insecure_transport,
)
from core.color import caution
from core.inventory import STATUS_FAILED, STATUS_OK, STATUS_PREVIEW, STATUS_UNCHANGED, Target
from core.ui import boxes, step_banner
from core.prompts import (
    require_collectives,
    CREDENTIALS_PATH,
    _parse_collectives,
    collective_for_target,
    prepare_collectives,
    resolve_allowed_sources,
)
from core.run import (
    preview_then_apply,
    ClientMap,
    login_collectives,
    fail_box,
    report_target_fields,
    rollback_prior,
    print_result,
    prompt_add_or_replace,
    select_appliances,
    ssh_failure_code,
)
from core.utils import (
    run_tool,
    confirm_typed_yes,
    halt,
    load_credentials,
    prompt_yes,
    resolve_with_timeout,
)
from core.checks import allow_source_key, format_scoped_ip, normalize_allow_source
from core.reports import begin_replaced_run, write_json_report


def _human_allow_error(exc: Exception) -> str:
    """Map Controller/PUT errors to one sentence for the operator."""
    text = str(exc)
    low = text.lower()
    if "nic" in low and "empty" in low:
        return "NIC cannot be blank. Leave NIC out for Any, or set eth0."
    if "portal.profiles" in low:
        return "This API user cannot see the portal profile (need Client Profile View)."
    if "http 422" in low:
        return "The Controller rejected this change. Check the report or turn on DEBUG."
    if "http 403" in low or "http 401" in low:
        return "This API user is not allowed to edit that appliance."
    if "empty allowSources" in text:
        return "Replace would wipe all allowed sources; that was blocked."
    return "Could not update who can reach this appliance. Check the report."


def _fail(target: Target, message: str) -> None:
    """Fail-soft one box. Console is human; the report keeps the detail, DEBUG prints it too."""
    low = message.lower()
    if "http " in low or "422" in message or "allowsources" in low:
        human = _human_allow_error(Exception(message))
    else:
        human = message
    # Per-box menu 6 failures are PUT refusals (E08); lockout stops the run as E20.
    fail_box(target, human, message, ssh_failure_code(message) or "E08")


def _normalize_source(entry: Any) -> Dict[str, Any]:
    """Use the shared check. The planner catches a bad row on that appliance instead of exiting."""
    return normalize_allow_source(entry)


def _source_key(entry: Dict[str, Any]) -> Tuple[str, int, str]:
    """Dedupe key: address, prefix length, nic (empty = Any), normalized exactly as the PUT does.

    It used to compare the raw values, so the preview could call a row new
    that the PUT then found already there (or the reverse). Prefix 0 stays 0
    (0.0.0.0/0 and ::/0 are valid rows).
    """
    return allow_source_key(entry)


def _is_host_route(address: str, netmask: int) -> bool:
    """True for /32 IPv4 or /128 IPv6 (exclude-self only applies to these)."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return netmask in (32, 128)
    if isinstance(ip, ipaddress.IPv4Address) and netmask == 32:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and netmask == 128:
        return True
    return False


def _ip_canon(addr: str) -> str:
    """Canonical IP string so fe80::1 and FE80:0:0:0:0:0:0:1 compare equal."""
    try:
        return format_scoped_ip(addr)
    except ValueError:
        return (addr or "").strip()


def _drop_self(
    entries: List[Dict[str, Any]], self_ips: List[str]
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Drop /32|/128 rows that match this appliance's own addresses."""
    own = {_ip_canon(ip) for ip in self_ips}
    kept: List[Dict[str, Any]] = []
    dropped: List[Dict[str, Any]] = []
    for item in entries:
        addr = item.get("address") or ""
        mask = int(item.get("netmask") or -1)
        if _is_host_route(addr, mask) and _ip_canon(addr) in own:
            dropped.append(item)
            continue
        kept.append(item)
    return kept, dropped


def _merge_entries(dst: List[Dict[str, Any]], rows: Any) -> None:
    """Append normalized rows onto dst, skipping duplicates."""
    if not isinstance(rows, list):
        return
    seen = {_source_key(x) for x in dst}
    for raw in rows:
        item = _normalize_source(raw)
        if not item:
            continue
        key = _source_key(item)
        if key in seen:
            continue
        seen.add(key)
        dst.append(item)


def _desired_slots(target: Target, col: dict) -> Dict[str, List[Dict[str, Any]]]:
    """Merge allowed_sources.all then allowed_sources.<function> per slot (deduped)."""
    src = col.get("allowed_sources") or {}
    if not isinstance(src, dict):
        return {}
    lower = {str(k).replace(" ", "").lower(): v for k, v in src.items()}
    by_slot: Dict[str, List[Dict[str, Any]]] = {}
    # A misspelled slot, or a block or slot of the wrong JSON type, used to be
    # skipped with no word and the rest of the plan applied, so the operator
    # thought a slot was set that was never sent. Each now fails this box
    # (ValueError, caught by _plan_one) and names the type, slot and reason.
    for fn in ("all", *target.functions):
        block = src.get(fn) or lower.get(str(fn).lower()) or {}
        if not isinstance(block, dict):
            raise ValueError(f"allowed_sources.{fn} is a JSON {type(block).__name__}, not an object of slots")
        for slot, rows in block.items():
            name = str(slot).strip().lower()
            if name not in ALLOW_SOURCES_SLOT_PARENT:
                raise ValueError(
                    f"allowed_sources.{fn}.{str(slot)[:40]} is not a slot name "
                    f"(use one of: {', '.join(sorted(ALLOW_SOURCES_SLOT_PARENT))})"
                )
            if not isinstance(rows, list):
                raise ValueError(f"allowed_sources.{fn}.{name} is a JSON {type(rows).__name__}, not a list of rows")
            # print(f"DEBUG allow: slot={name!r} rows={len(rows)}")
            _merge_entries(by_slot.setdefault(name, []), rows)
    return by_slot


def _slots_to_parents(
    by_slot: Dict[str, List[Dict[str, Any]]]
) -> Dict[str, List[Dict[str, Any]]]:
    """spa + https both map to clientInterface — union those lists."""
    by_parent: Dict[str, List[Dict[str, Any]]] = {}
    for slot, rows in by_slot.items():
        parent = ALLOW_SOURCES_SLOT_PARENT.get(slot)
        if not parent or not rows:
            continue
        _merge_entries(by_parent.setdefault(parent, []), rows)
    return by_parent


def _fmt_key(key: tuple) -> str:
    """One row key (address, prefix, nic) as the plan shows rows: 192.0.2.10/32 on eth0."""
    address, prefix, nic = key
    return f"{address}/{prefix}" + (f" on {nic}" if nic else "")


def _fmt(entries: List[Dict[str, Any]]) -> str:
    """One-line list so the operator can see address, prefix, and NIC together."""
    if not entries:
        return "(none)"
    parts = []
    for e in entries:
        item = f"{e.get('address')}/{e.get('netmask')}"
        if e.get("nic"):
            item += f" on {e['nic']}"
        parts.append(item)
    return ", ".join(parts)


def _parent_label(parent: str) -> str:
    """API parent name → GUI label (SSH, SPA/HTTPS, …)."""
    return ALLOW_SOURCES_PARENT_LABEL.get(parent, parent)


def _resolve_peer(host: str) -> list:
    """Bounded name lookup (core.utils.resolve_with_timeout). A hung resolver must not block the lockout check."""
    return resolve_with_timeout(host, None, SSH_PRIME_TIMEOUT, socket.AF_UNSPEC, socket.SOCK_DGRAM) or []


def _outbound_ip(peer: str) -> str:
    """Local address this host would use to reach peer. Name lookup is bounded so a dead resolver cannot stall the lockout check."""
    text = (peer or "").strip()
    if not text:
        return ""
    host = text
    if host.startswith("[") and "]" in host:
        host = host[1:host.index("]")]
    targets = []
    try:
        ip = ipaddress.ip_address(host.split("%", 1)[0])
        family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
        targets.append((family, host if ip.is_link_local else str(ip)))
    except ValueError:
        # print(f"DEBUG lockout: resolve {host!r}")
        infos = _resolve_peer(host)
        seen = set()
        for family, _socktype, _proto, _canon, sockaddr in infos:
            addr = sockaddr[0].split("%", 1)[0]
            if (family, addr) in seen:
                continue
            seen.add((family, addr))
            targets.append((family, addr))
    for family, addr in targets:
        sock = None
        try:
            sock = socket.socket(family, socket.SOCK_DGRAM)
            sock.settimeout(SSH_PRIME_TIMEOUT)
            sock.connect((addr, 443))
            return sock.getsockname()[0]
        except OSError:
            continue
        finally:
            if sock is not None:
                sock.close()
    return ""


def _protected_items():
    """Configured admin, SIEM, or bastion addresses. Empty means only this host is checked."""
    out = []
    for raw in ALLOW_SOURCES_PROTECTED:
        text = str(raw).strip()
        if not text:
            continue
        try:
            if "/" in text:
                out.append(ipaddress.ip_network(text, strict=False))
            else:
                scoped = format_scoped_ip(text)
                ipaddress.ip_address(scoped.split("%", 1)[0])
                out.append(scoped)
        except ValueError:
            # A config.py typo, not a lockout: E22 points at the setting to fix.
            halt("E22", f"ALLOW_SOURCES_PROTECTED entry is not an IP or CIDR: {text}")
    return out


def _rows_cover(item, rows: List[Dict[str, Any]]) -> bool:
    """A nic-specific row cannot prove coverage from this host."""
    if isinstance(item, str):
        return _rule_allows(item, rows)
    if isinstance(item, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return _rule_allows(str(item), rows)
    for row in rows:
        if str(row.get("nic") or "").strip():
            continue
        try:
            net = ipaddress.ip_network(
                f"{row.get('address')}/{int(row.get('netmask'))}",
                strict=False,
            )
        except (TypeError, ValueError):
            continue
        if item.version == net.version and item.subnet_of(net):
            return True
    return False


def _rule_allows(local_ip: str, rows: List[Dict[str, Any]]) -> bool:
    """True if local_ip is inside any row's CIDR (any prefix length)."""
    if not local_ip or not rows:
        return False
    try:
        scoped = format_scoped_ip(local_ip)
        addr = ipaddress.ip_address(scoped.split("%", 1)[0])
    except ValueError:
        return False
    for row in rows:
        try:
            net = ipaddress.ip_network(
                f"{row.get('address')}/{int(row.get('netmask'))}",
                strict=False,
            )
        except (TypeError, ValueError):
            continue
        nic = str(row.get("nic") or "").strip()
        if nic:
            # Egress NIC on the appliance is unknown from this host. Fail closed.
            # print(f"DEBUG lockout: nic set, skip {row.get('address')}")
            continue
        row_scoped = format_scoped_ip(str(row.get("address") or ""))
        if (
            addr.is_link_local
            and "%" in scoped
            and "%" in row_scoped
            and row_scoped != scoped
        ):
            continue
        if addr in net:
            # print(f"DEBUG lockout: {local_ip} in {net}")
            return True
    return False


def _print_plan(
    label: str,
    mode: str,
    desired: Dict[str, List[Dict[str, Any]]],
    adds: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    current: Optional[Dict[str, set]] = None,
) -> None:
    """Dry-run: GUI slot names. DEBUG dumps the raw parent dict separately.

    adds (Add mode, when the box's slots were read): the rows each slot really
    gains. The slot then shows "+ rows" and how many planned rows are already
    there, or "already set"; before, every planned row read as "would add"
    even when the slot held it. Without adds the planned rows are shown.

    current (Replace, when the box's slots were read): each slot's rows today,
    by key. The slot then shows "- removed", "+ added" and "= kept"; before,
    only the resulting rows were shown, so a removal (the change that can lock
    people out) could only be found by comparing with the Current lines.
    """
    print(f"      {label}: would {mode}")
    width = max(len(_parent_label(p)) for p in desired) if desired else 3
    pad = " " * (width + 2)
    for parent, rows in desired.items():
        if current is not None and parent in current:
            have = current[parent]
            want = {_source_key(e) for e in rows}
            removed = [k for k in sorted(have - want, key=str)]
            added = [e for e in rows if _source_key(e) not in have]
            kept = [e for e in rows if _source_key(e) in have]
            name = f"{_parent_label(parent):<{width}}"
            parts = []
            if removed:
                parts.append(caution("- " + ", ".join(_fmt_key(k) for k in removed), stream=sys.stdout))
            if added:
                parts.append("+ " + _fmt(added))
            if kept:
                parts.append("= " + _fmt(kept) + "  (kept)")
            for n, part in enumerate(parts or ["no change"]):
                print(f"            {name if n == 0 else pad[:-2]}  {part}")
            continue
        if adds is None or parent not in adds:
            print(f"            {_parent_label(parent):<{width}}  {_fmt(rows)}")
            continue
        new = adds[parent]
        there = len(rows) - len(new)
        if not new:
            print(f"            {_parent_label(parent):<{width}}  already set")
            continue
        tail = f"  (already there: {there})" if there else ""
        print(f"            {_parent_label(parent):<{width}}  + {_fmt(new)}{tail}")


def _counts_line(
    counts: Dict[str, int],
    adds: Optional[Dict[str, List[Dict[str, Any]]]] = None,
    *,
    overwrite: bool = False,
) -> str:
    """OK-line extra per slot: 'SSH +2 (4 total), 3 slot(s) already set' for Add, 'SSH 3 (replaced)' for Replace.

    counts are the slot totals after the PUT; adds are the rows the preview
    found new. A bare total ("SSH 4") read as four rows added. Without adds
    (the slots could not be read) the total is shown as "(n total)".
    """
    parts = []
    unchanged = 0
    for parent, total in counts.items():
        name = _parent_label(parent)
        if overwrite:
            parts.append(f"{name} {total} (replaced)")
        elif adds is not None and parent in adds:
            if not adds[parent]:
                # Listing "+0" slots buried the one real change.
                unchanged += 1
                continue
            parts.append(f"{name} +{len(adds[parent])} ({total} total)")
        else:
            parts.append(f"{name} ({total} total)")
    if unchanged:
        parts.append(f"{unchanged} slot(s) already set")
    return ", ".join(parts)


def _fmt_slot_keys(keys: Any) -> str:
    """One slot's current rows from peek_allow_slots keys (address, prefix, nic), sorted for a stable line."""
    rows = [{"address": a, "netmask": m, "nic": n} for a, m, n in sorted(keys)]
    return _fmt(rows)


def _prompt_merge_mode(clients: ClientMap, selected: List[Target]) -> bool:
    """Ask add vs replace. True = replace. Q cancels."""
    sample = selected[0]
    client = clients.get(int(sample.collective))
    # Per slot: one merged list hid which slot each row is in.
    lines = [f"Current allowed sources on {sample.label()}:"]
    if client is not None:
        try:
            slots = client.peek_allow_slots(sample.appliance_id)
            for parent, slot in slots.items():
                shown = "(empty: any address)" if slot["empty"] else _fmt_slot_keys(slot["keys"])
                lines.append(f"        {_parent_label(parent):<10} {shown}")
        except Exception as exc:
            print(f"      Could not read current allowSources: {exc}", file=sys.stderr)
    return prompt_add_or_replace(
        "\n".join(lines),
        add_line="Add (append onto each matching slot, skip duplicates)",
        replace_line="Replace (overwrite each matching slot that already exists)",
        extra="SSH/SPA/ping/SNMP per type; admin=Controller/LogServer; https=Portal.",
    )


def _plan_one(
    target: Target, collectives: list
) -> Dict[str, List[Dict[str, Any]]]:
    """Build parent→rows for one box. A bad row fails this box only, so the rest of the fleet is still planned."""
    try:
        return _plan_one_checked(target, collectives)
    except ValueError as exc:
        _fail(target, str(exc))
        return {}


def _plan_one_checked(
    target: Target, collectives: list
) -> Dict[str, List[Dict[str, Any]]]:
    """Raise on a bad row so the wrapper can fail this box without leaving the plan half-built."""
    col = collective_for_target(target, collectives)
    by_slot = _desired_slots(target, col)
    dropped_all: List[Dict[str, Any]] = []
    for slot, rows in list(by_slot.items()):
        kept, dropped = _drop_self(rows, target.self_ips)
        by_slot[slot] = kept
        dropped_all.extend(dropped)
    if dropped_all:
        print(
            f"      {target.label()}: excluded self /32|/128 {_fmt(dropped_all)}",
            file=sys.stderr,
        )
    return _slots_to_parents(by_slot)


def _ssh_peer(target: Target) -> str:
    """Admin address used to guess this PC's outbound IP toward the appliance.

    The lockout check also tests the session SSH address (see _lockout_peers).
    """
    # print(f"DEBUG lockout: peer admin={target.ssh_ip!r} session={target.session_ssh_host()!r}")
    return target.ssh_ip or target.ssh_fqdn or (target.self_ips[0] if target.self_ips else "")


def _lockout_peers(target: Target) -> List[str]:
    """Admin address plus the session SSH address, when they differ.

    The session address is the route the operator really uses to reach this box.
    Testing only the admin IP could pass a Replace that cuts that route off.
    """
    peers = []
    for peer in (target.session_ssh_host(), _ssh_peer(target)):
        if peer and peer not in peers:
            peers.append(peer)
    return peers


def _plan_key(target: Target) -> str:
    """Label can collide. The appliance id cannot, so the plan stays with that box."""
    return f"{target.collective}:{target.appliance_id}"


def _check_lockout(
    selected: List[Target],
    plans: Dict[str, Dict[str, List[Dict[str, Any]]]],
    *,
    mode: str = "replace",
) -> None:
    """Halt E20 if the SSH/Admin/SPA HTTPS rows a slot will hold afterwards would not match this host.

    plans must hold each slot's rows after the change: Replace's new rows, or
    for an Add onto an empty (open-to-any) slot, the rows being added. mode
    only changes the wording ("replace" or "add").
    """
    checks = []
    if ALLOW_SOURCES_LOCKOUT_SSH:
        checks.append(("sshServer", "SSH"))
    if ALLOW_SOURCES_LOCKOUT_HTTPS:
        checks.append(("adminInterface", "Admin/API"))
        checks.append(("clientInterface", "SPA/HTTPS"))
    if not checks:
        return
    blocked = []
    for target in selected:
        if target.status == STATUS_FAILED:
            continue
        desired = plans.get(_plan_key(target)) or {}
        if not any(desired.get(parent) for parent, _label in checks):
            # Nothing here this check judges (an unchanged box, or only Ping or
            # SNMP changes): skip the name and route lookups for this box.
            continue
        # Every route this computer may use to the box: the admin address and, when an
        # earlier menu found one, the address SSH is actually using this session.
        local_ips = []
        unresolved = []
        for peer in _lockout_peers(target):
            local_ip = _outbound_ip(peer)
            if DEBUG:
                print(
                    f"      DEBUG lockout: {target.label()} local={local_ip!r} peer={peer!r}",
                    file=sys.stderr,
                )
            if not local_ip:
                unresolved.append(peer)
            elif local_ip not in local_ips:
                local_ips.append(local_ip)
        for parent, label in checks:
            rows = desired.get(parent) or []
            if not rows:
                continue
            # The label the rest of the run uses (1.hit-agr-001), not the raw appliance name.
            host = target.label()
            verb = {
                "SSH": "SSH to",
                "Admin/API": "reach Admin/API on",
                "SPA/HTTPS": "reach SPA/HTTPS on",
            }.get(label, f"use {label} on")
            if not local_ips or unresolved:
                blocked.append(
                    f"Could not tell this computer's address toward {host} ({label})."
                )
                if not local_ips:
                    continue
            for local_ip in local_ips:
                if not _rule_allows(local_ip, rows):
                    blocked.append(
                        f"This computer ({local_ip}) would no longer be allowed to {verb} {host}."
                    )
            for item in _protected_items():
                if not _rows_cover(item, rows):
                    blocked.append(
                        f"Protected {item} would no longer be allowed to {verb} {host}."
                    )
    if blocked:
        if mode == "add":
            halt(
                "E20",
                "Add would limit a slot that is open to any address and lock this computer out",
                "Add this computer's IP (and every ALLOW_SOURCES_PROTECTED address) to those slots, "
                "or turn off lockout in Settings (menu S).",
                details=blocked,
            )
        halt(
            "E20",
            "Replace would lock this computer out",
            "Add this computer's IP, use Add instead of Replace, or turn off lockout in Settings (menu S).",
            details=blocked,
        )


def _wide_rows(plans: Dict[str, Dict[str, List[Dict[str, Any]]]]) -> List[str]:
    """Rows whose prefix opens a very large range (shorter than ALLOW_SOURCES_WIDE_V4 / _V6)."""
    out = []
    for rows_by_parent in plans.values():
        for parent, rows in (rows_by_parent or {}).items():
            for row in rows or []:
                try:
                    ip = ipaddress.ip_address(str(row.get("address") or "").split("%", 1)[0])
                    mask = int(row.get("netmask"))
                except (TypeError, ValueError):
                    continue
                floor = ALLOW_SOURCES_WIDE_V4 if ip.version == 4 else ALLOW_SOURCES_WIDE_V6
                if mask < floor:
                    text = f"{row.get('address')}/{mask} ({_parent_label(parent)})"
                    if text not in out:
                        out.append(text)
    return out


def _confirm_wide_prefixes(plans: Dict[str, Dict[str, List[Dict[str, Any]]]]) -> bool:
    """Ask before a very wide prefix is applied. Anything but yes cancels.

    A prefix such as /1 lets about half of all addresses reach SSH, Admin or
    HTTPS on the box, which is almost never what the operator meant.
    """
    wide = _wide_rows(plans)
    # print(f"DEBUG allow: wide={wide!r}")
    if not wide:
        return True
    print("\n      These rows allow a very large address range:", file=sys.stderr)
    for text in wide:
        print(f"        {text}", file=sys.stderr)
    return prompt_yes("      Apply them anyway? [y/N]: ")


# Replace: each box's slot keys as the preview read them, so the final
# "Replace plan (all changes)" can show removals too. Filled by _preview.
_REPLACE_CURRENT: Dict[str, Dict[str, set]] = {}


def _confirm_replace(
    selected: List[Target],
    plans: Dict[str, Dict[str, List[Dict[str, Any]]]],
) -> None:
    """Always-on two-step confirm: y, then type YES. Not configurable."""
    print("\n      Replace plan (all changes):")
    for target in selected:
        desired = plans.get(_plan_key(target))
        if desired:
            _print_plan(target.label(), "replace", desired, current=_REPLACE_CURRENT.get(_plan_key(target)))
    if not prompt_yes("\n      Proceed with replace? [y/N]: "):
        print("      Cancelled.")
        raise SystemExit(0)
    # A wrong answer asks again (core.utils.confirm_typed_yes); only N, Q or Enter cancels.
    if not confirm_typed_yes("      Type YES to confirm replace (N cancels): "):
        print("      Cancelled.")
        raise SystemExit(0)


def _narrowing_plans(
    plans: Dict[str, Dict[str, List[Dict[str, Any]]]],
    narrowing: Dict[str, List[str]],
) -> Dict[str, Dict[str, List[Dict[str, Any]]]]:
    """Only the slots that are open to any address today, with the rows they will hold after an Add.

    An empty slot holds exactly the added rows afterwards, so these plans are
    what the lockout check must judge. A slot that already has rows only
    gains rows in Add mode, so nobody who could connect before loses access.
    """
    out: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}
    for key, parents in narrowing.items():
        desired = plans.get(key) or {}
        picked = {p: desired[p] for p in parents if desired.get(p)}
        if picked:
            out[key] = picked
    return out


def _confirm_narrowing(
    selected: List[Target],
    narrow_plans: Dict[str, Dict[str, List[Dict[str, Any]]]],
) -> bool:
    """Two-step confirm (y, then YES) for an Add that limits an open slot. False cancels; nothing is sent.

    The same strength as Replace's confirm, because the effect is the same:
    every source not listed loses access to that slot.
    """
    print(caution("\n      These slots are open to ANY address now. After this, only the listed rows may connect:",
                  stream=sys.stderr), file=sys.stderr)
    for target in selected:
        desired = narrow_plans.get(_plan_key(target))
        if not desired:
            continue
        for parent, rows in desired.items():
            print(f"        {target.label()}  {_parent_label(parent)}: {_fmt(rows)}", file=sys.stderr)
    if not prompt_yes("\n      Limit these slots? [y/N]: "):
        return False
    return confirm_typed_yes("      Type YES to confirm (N cancels): ")


def _plan_all(selected: List[Target], collectives: list) -> Dict[str, Dict[str, List[Dict[str, Any]]]]:
    """Build every box's plan once, before the preview: the preview, the confirm and the live run all use it.

    Called by the preview right after the step 4 banner.

    Before, the plan was rebuilt three or four times per box (and its
    "excluded self" line printed each time). A bad row fails only that box.
    """
    plans: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}
    for target in selected:
        if target.status == STATUS_FAILED:
            continue
        desired = _plan_one(target, collectives)
        if target.status == STATUS_FAILED:
            continue
        if not desired:
            # Said in terms the operator can act on; "slot merge / exclude-self" was internal wording.
            _fail(target, f"no allowed-source rows apply to this box (types all and {', '.join(target.functions) or '-'}"
                          f"; this computer's own /32 rows are left out). Check collective {target.collective}'s "
                          "allowed_sources in menu C")
            continue
        plans[_plan_key(target)] = desired
    return plans


def _preview(
    selected: List[Target],
    clients: ClientMap,
    collectives: list,
    plans,
    *,
    overwrite: bool,
    narrowing: Optional[Dict[str, List[str]]] = None,
    adds: Optional[Dict[str, Dict[str, List[Dict[str, Any]]]]] = None,
    fresh: Optional[Dict[str, Dict[str, List[Dict[str, Any]]]]] = None,
) -> None:
    """Step 4 preview: build each box's plan once (into plans), then show it or "already set"; nothing sent.

    fresh (both modes, when the slots were read): the planned rows each box
    does not have yet, so the Replace confirm asks about a wide row only when
    it is new. A box whose slots could not be read gets no entry, and the
    confirm then asks about every wide row (fail closed).

    The plans are built after the banner, so their "excluded self" and bad-row
    lines print under step 4; the confirm and the live run reuse them.

    Each box's slots are read one by one. In Add mode, "already set" needs
    every planned row in its own slot (a row in SSH does not cover Admin),
    and a planned slot that is empty today (open to any address) is recorded
    in narrowing: Add onto it takes access away, so the confirm treats it like
    a Replace. When the slots cannot be read, every planned slot is recorded
    (fail closed: the stricter confirm runs).
    """
    step_banner("[3/3]", "Update allowed sources via the Controller API", boxes(len(selected)))
    plans.update(_plan_all(selected, collectives))
    if narrowing is None:
        narrowing = {}
    if adds is None:
        adds = {}
    if fresh is None:
        fresh = {}
    _REPLACE_CURRENT.clear()
    mode = "replace" if overwrite else "add"
    for target in selected:
        key = _plan_key(target)
        desired = plans.get(key)
        if target.status == STATUS_FAILED or not desired:
            continue
        target.status = STATUS_PREVIEW
        client = clients.get(int(target.collective))
        slots = None
        if client is not None:
            try:
                slots = client.peek_allow_slots(target.appliance_id)
            except Exception as exc:  # noqa: BLE001 - the preview stays up; the confirm fails closed
                print(f"      {target.label()}: could not read the current allowed sources ({type(exc).__name__}); "
                      "treating every planned slot as open to any address", file=sys.stderr)
        if slots is None:
            open_now = list(desired)
        else:
            open_now = [p for p in desired if p in slots and slots[p]["empty"]]
        if open_now:
            narrowing[key] = open_now
        if slots is not None:
            fresh[key] = {
                p: [e for e in desired[p] if p not in slots or _source_key(e) not in slots[p]["keys"]]
                for p in desired
            }
        box_adds = None
        if slots is not None and not overwrite:
            # The rows each existing slot really gains (a slot the box lacks is not written).
            box_adds = {
                p: [e for e in desired[p] if _source_key(e) not in slots[p]["keys"]]
                for p in desired if p in slots
            }
            adds[key] = box_adds
        if slots is not None:
            present = [p for p in desired if p in slots]
            if overwrite:
                # Replace changes nothing when every slot it writes already holds
                # exactly the planned rows (order aside, no extra or unreadable
                # row). It used to go through y, typed YES and a PUT anyway.
                same = present and all(
                    {_source_key(e) for e in desired[p]} == slots[p]["keys"]
                    and slots[p].get("rows", -1) == len(slots[p]["keys"])
                    for p in present
                )
            else:
                same = present and all(
                    {_source_key(e) for e in desired[p]} <= slots[p]["keys"] for p in present
                )
            # print(f"DEBUG allow: {target.label()} already set={bool(same)} mode={mode}")
            if same:
                target.status = STATUS_UNCHANGED
                print_result(target, "already set")
                narrowing.pop(key, None)
                continue
        box_current = None
        if overwrite and slots is not None:
            box_current = {p: set(slots[p]["keys"]) for p in desired if p in slots}
            _REPLACE_CURRENT[key] = box_current
        _print_plan(target.label(), mode, desired, box_adds, current=box_current)
        for parent in open_now:
            print(caution(f"            {_parent_label(parent)}: open to ANY address now -> after this, only the rows above",
                          stream=sys.stdout))
        if DEBUG:
            print(f"      DEBUG allow: {target.label()} {mode} {desired!r} open_now={open_now!r}", file=sys.stderr)


def _apply_live(
    confirmed: List[Target],
    clients: ClientMap,
    plans,
    *,
    overwrite: bool,
    narrowing: Optional[Dict[str, List[str]]] = None,
    adds: Optional[Dict[str, Dict[str, List[Dict[str, Any]]]]] = None,
) -> None:
    """Step 4 live: PUT each confirmed box's plan. A PUT failure rolls back earlier boxes and stops.

    The lockout check and the replace, narrowing and wide-prefix confirms
    already ran in main's confirm, on these same plans. narrowing tells the
    PUT which open slots were confirmed, so a slot emptied after the preview
    is refused instead of silently limited.
    """
    narrowing = narrowing or {}
    adds = adds or {}
    step_banner("[3/3]", "Update allowed sources via the Controller API", boxes(len(confirmed)))
    if overwrite and plans:
        begin_replaced_run()
    done = []
    # print(f"DEBUG allow: live boxes={[t.label() for t in confirmed]}")
    for target in confirmed:
        desired = plans.get(_plan_key(target))
        if not desired:
            continue
        client = clients.get(int(target.collective))
        if client is None:
            _fail(target, "no API client for this collective")
            continue
        try:
            counts = client.update_allow_sources(
                target.appliance_id,
                desired,
                overwrite=overwrite,
                snapshot_label=target.label(),
                narrowing_ok=narrowing.get(_plan_key(target), ()),
            )
            target.status = STATUS_OK
            done.append((target, client))
            line = _counts_line(counts, adds.get(_plan_key(target)), overwrite=overwrite)
            # Kept as the report's detail: the report is the run record, and it
            # used to say nothing about which slots a run changed.
            target.detail = line
            print_result(target, line)
            if DEBUG:
                print(
                    f"      DEBUG allow: {target.label()} counts={counts!r} desired={desired!r}",
                    file=sys.stderr,
                )
        except Exception as exc:  # noqa: BLE001 - a guard refusal (AppliancePutError) or any other error stops the same way
            _fail(target, str(exc))
            rollback_prior(done)
            break


def _emit_report(
    collectives: list,
    selected: List[Target],
    *,
    overwrite: bool,
    dry_run: bool,
    started_at: str,
) -> None:
    """Write reports/allowed-sources-*.json (no secrets)."""
    if not (WRITE_RUN_REPORT or DEBUG):
        return
    report = {
        "script": "allowed-sources",
        "started_at": started_at,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "dry_run": dry_run,
        "overwrite": overwrite,
        "ok_count": sum(1 for t in selected if t.status == STATUS_OK),
        "preview_count": sum(1 for t in selected if t.status == STATUS_PREVIEW),
        "failed_count": sum(1 for t in selected if t.status == STATUS_FAILED),
        "collectives": [
            {"index": int(c["index"]), "fqdn": c.get("fqdn", ""), "agip": c.get("agip", "")}
            for c in collectives
        ],
        "targets": [
            {
                # self_ips are listed on purpose (the lockout check uses them);
                # the error text still has its SSH addresses replaced.
                **report_target_fields(t),
                "functions": t.functions,
                "self_ips": t.self_ips,
            }
            for t in selected
        ],
    }
    write_json_report("allowed-sources", report)


def main() -> None:
    """Menu 6: preview allowed sources, then apply (replace uses y + YES)."""
    warn_insecure_transport()
    creds = load_credentials(CREDENTIALS_PATH)
    collectives = _parse_collectives(creds)
    require_collectives(collectives)
    prepare_collectives(creds, collectives, need_ssh=False)
    missing = []
    for col in collectives:
        src = resolve_allowed_sources(col, creds)
        col["allowed_sources"] = src
        if not src:
            missing.append(col.get("fqdn") or col.get("agip") or str(col.get("index")))
    if missing:
        halt("E19", "Allowed sources are missing for: " + ", ".join(missing))
    clients = login_collectives(collectives, step="[1/3]")
    selected = select_appliances(clients, step="[2/3]")
    overwrite = _prompt_merge_mode(clients, selected)
    plans: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}  # filled by the preview
    # Planned slots that are open to any address today, per box (filled by the preview).
    narrowing: Dict[str, List[str]] = {}
    # Add mode: the rows each box's slots really gain (filled by the preview).
    adds: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}
    # Both modes: the planned rows not on each box yet (filled by the preview).
    fresh: Dict[str, Dict[str, List[Dict[str, Any]]]] = {}

    def _confirm(waiting) -> bool:
        """Menu 6's own confirm, then the wide-prefix question.

        Replace: lockout check and its two-step yes. Add that limits an open
        slot: the lockout check on those slots and the same two-step yes.
        Any other Add: one y/N.
        """
        keys = {_plan_key(t) for t in waiting}
        mine = {k: v for k, v in plans.items() if k in keys}
        narrow = _narrowing_plans(mine, {k: v for k, v in narrowing.items() if k in keys})
        if overwrite:
            # print(f"DEBUG plans: n={len(mine)}")
            _check_lockout(selected, mine)
            _confirm_replace(selected, mine)
        elif narrow:
            # print(f"DEBUG allow: narrowing boxes={len(narrow)}")
            _check_lockout(selected, narrow, mode="add")
            if not _confirm_narrowing(selected, narrow):
                print("      Cancelled. Nothing was changed.")
                return False
        else:
            if not prompt_yes(f"\n      Apply these allowed-source changes to {boxes(len(waiting))} now? [y/N]: "):
                return False
        # Ask about wide rows only where they are really being added: a /0
        # already in a slot was listed again on every Add, and on every Replace
        # (a third question about rows already there teaches a reflex y).
        if overwrite:
            wide_from = {k: fresh.get(k, v) for k, v in mine.items()}
            kept = [w for w in _wide_rows(mine) if w not in _wide_rows(wide_from)]
            if kept:
                print("\n      Wide rows already on the box (kept, not asked about): " + ", ".join(kept), file=sys.stderr)
        else:
            wide_from = {k: adds.get(k, v) for k, v in mine.items()}
        if not _confirm_wide_prefixes(wide_from):
            print("      Cancelled. Nothing was changed.")
            return False
        return True

    preview_then_apply(
        selected,
        preview=lambda: _preview(selected, clients, collectives, plans, overwrite=overwrite, narrowing=narrowing,
                                 adds=adds, fresh=fresh),
        apply=lambda go: _apply_live(go, clients, plans, overwrite=overwrite, narrowing=narrowing, adds=adds),
        report=lambda dry, at: _emit_report(collectives, selected, overwrite=overwrite, dry_run=dry, started_at=at),
        prompt="",
        confirm=_confirm,
    )
    if any(t.status == STATUS_FAILED for t in selected):
        sys.exit(1)


if __name__ == "__main__":
    run_tool(main)
