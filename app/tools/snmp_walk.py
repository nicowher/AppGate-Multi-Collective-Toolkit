"""Walk-only check (no SSH, no config push).

Reached via ``python app/main.py 2`` (or ``walk``) or launcher menu option 2.

  1) Single IP / FQDN: walk as every SNMP user that applies (the matching collective's,
     else the global ones, else a collective the operator picks). Never asks for SSH.
  2) Controller list: API login + inventory/exclude, then walk each box as
      every user of its collective (the address an earlier menu found this
      session, else admin hostname, admin IP, then the other NIC IPs). No SSH secrets.

Each user walks the system group, or the first OID of its view when the view
does not include the system group (core.snmp_model.SnmpUser.walk_oid).
"""
import os
import sys

_APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

from datetime import datetime, timezone
from typing import List

from core.ui import boxes, run_summary, step_banner
from core.inventory import STATUS_FAILED, STATUS_OK
from core.run import fail_box, login_collectives, print_result, select_appliances
from config import (
    APPLIANCE_SKIP_STATUS_READONLY,
    DEBUG,
    WALK_CONCURRENCY,
    WRITE_RUN_REPORT,
    warn_insecure_transport,
)

from core.prompts import (
    require_collectives,
    CREDENTIALS_PATH,
    parse_collectives,
    require_value,
    collective_for_target,
    prepare_collectives,
    snmp_config,
)
from core.snmp_model import resolve_snmp
from core.snmp_validate import USM_ERROR_HINTS, SNMPValidator, walk_hint, walk_users
from core.utils import (
    halt,
    run_tool,
    load_credentials,
    print_error,
    prompt_choice,
    prompt_yes,
)
from core.batch import run_target_batch
from core.checks import is_valid_host
from core.reports import write_json_report


def _single_walk_hosts(creds: dict, typed: str) -> list:
    """If the typed FQDN matches a collective, also try that Controller's agip."""
    hosts = [typed]
    raw = creds.get("collectives")
    items = raw if isinstance(raw, list) else []
    if not items and (creds.get("fqdn") or creds.get("agip")):
        items = [{"fqdn": creds.get("fqdn"), "agip": creds.get("agip")}]
    typed_l = typed.strip().lower()
    for item in items:
        if not isinstance(item, dict):
            continue
        fqdn = str(item.get("fqdn") or item.get("hostname") or "").strip()
        agip = str(item.get("agip") or "").strip()
        if fqdn.lower() == typed_l and agip and agip not in hosts:
            hosts.append(agip)
    return hosts


def _snmp_users_of(item: dict, creds: dict, label: str) -> list:
    """One collectives[] row's SNMP users (its own list, else the global one). E21 on a bad value."""
    try:
        return resolve_snmp(item, creds).users
    except ValueError as exc:
        halt("E21", f"SNMP settings for {label} cannot be used", str(exc))


def _collective_rows(creds: dict) -> list:
    """The collectives[] rows as objects (a one-Controller file counts as one row)."""
    raw = creds.get("collectives")
    if isinstance(raw, list) and raw:
        return [r for r in raw if isinstance(r, dict)]
    return [creds] if (creds.get("fqdn") or creds.get("agip")) else []


def _users_for_address(creds: dict, typed: str) -> list:
    """The SNMP users a single-address walk uses for this address.

    1. The address is a Controller's FQDN or IP in credentials.json: that
       collective's users (its own list, else the global one).
    2. Otherwise the global users.
    3. No global users but some collective has its own: ask which collective's
       users to walk with (Enter cancels this address). Before, this case
       stopped with E25 although users were set.
    """
    rows = _collective_rows(creds)
    typed_l = typed.strip().lower()
    for i, item in enumerate(rows, 1):
        names = {str(item.get("fqdn") or item.get("hostname") or "").strip().lower(), str(item.get("agip") or "").strip().lower()}
        if typed_l in names:
            users = _snmp_users_of(item, creds, f"collective {i}")
            if users:
                return users
    global_users = _snmp_users_of({}, creds, "Global defaults")
    if global_users:
        return global_users
    with_users = [(i, item) for i, item in enumerate(rows, 1) if _snmp_users_of(item, creds, f"collective {i}")]
    if not with_users:
        halt("E25", "No SNMP users for a single-address walk", "Add SNMP users in menu C (Global defaults or a collective).")
    print("      No global SNMP users. Walk with the users of which collective?")
    for i, item in with_users:
        print(f"        {i}) {str(item.get('fqdn') or item.get('agip') or '?')}")
    choices = {str(i): item for i, item in with_users}
    while True:
        raw = input("      Collective number (Enter skips this address): ").strip()
        if not raw:
            return []
        if raw in choices:
            # print(f"DEBUG walk-single: users from collective {raw}")
            return _snmp_users_of(choices[raw], creds, f"collective {raw}")
        print("      Choose one of the numbers listed.", file=sys.stderr)


def _walk_single(creds: dict) -> int:
    """Walk addresses the operator types, as every user that applies to that address (see _users_for_address). Never defaults to the Controller agip, which would walk the Controller instead of the box."""
    any_fail = False
    while True:
        # Always prompt. Do not default to Controller agip (that walks the Controller).
        source = {}
        ip = require_value(
            source,
            "agip",
            "Appliance FQDN or IP to walk",
            validator=is_valid_host,
        )
        hosts = _single_walk_hosts(creds, ip)
        users = _users_for_address(creds, ip)
        # print(f"DEBUG walk-single: hosts={hosts}")
        if DEBUG:
            print(f"      DEBUG walk-single: hosts={hosts} users={len(users)}", file=sys.stderr)
        if users:
            print(f"\n      SNMP walk {hosts}...")
        for user in users:
            validator = SNMPValidator()
            ok = validator.validate_snmp_walk(
                hosts, user.name, user.auth, user.priv, label=f"{ip} {user.name}",
                auth_protocol=user.auth_name, priv_protocol=user.priv_name, oid=user.walk_oid(),
                level=user.level,
            )
            state = "PASSED" if ok else "FAILED"
            print(f"      [{state:<7}] {ip} as {user.name} (.{user.walk_oid()})")
            if not ok and validator.last_error:
                # The reason was only shown with DEBUG before; a bare FAILED gave nothing to act on.
                print(f"                {validator.last_error}")
            if DEBUG:
                print(f"      DEBUG walk-single: user={user.name} ok={ok} hosts={hosts!r}", file=sys.stderr)
            if not ok:
                any_fail = True
        if not prompt_yes("      Walk another IP? [y/N]: "):
            break
    return 1 if any_fail else 0


# Failure text that points at the local SNMP library rather than the box.
_LIBRARY_WORDS = ("cfb", "import", "pysnmp", "cryptograph", "module")


def _walk_hints(selected: list) -> List[str]:
    """Closing hints that match why the boxes failed, instead of one fixed list.

    Before, every run ended with the CFB and vendor-wheel hint, even when every
    box had answered "unknown user" or "wrong digest", which is about neither.
    A definite SNMPv3 answer means the box's user differs from credentials.json,
    so menu 1 is the fix; the library hint shows only for a library failure.
    """
    texts = [f"{t.error} {t.detail}".lower() for t in selected if t.status == STATUS_FAILED]
    usm_hints = {h for _n, h in USM_ERROR_HINTS}
    usm = [x for x in texts if walk_hint(x) or any(h in x for h in usm_hints)]
    hints = []
    if usm:
        hints.append(f"{len(usm)} box(es) answered, but a user is missing or its passphrases or algorithms differ: "
                     "run menu 1 on these boxes.")
    if len(usm) < len(texts):
        hints.append("Each address in turn (session address, admin name, admin IP, other IPs): check UDP/161, "
                     "SNMP user/auth/priv, and leftover usmUser.")
    if any(w in x for x in texts for w in _LIBRARY_WORDS):
        hints.append("Lab: pysnmp CFB warning is harmless. Air-gap: install vendor wheels (menu D).")
    # print(f"DEBUG walk hints: failed={len(texts)} usm={len(usm)}")
    return hints


def _walk_inventory(creds: dict) -> int:
    """Walk every selected appliance from the Controller inventory, in parallel, on the address SSH found this session if there is one."""
    # Recorded before login, like the other menus' reports, so the walk report shows how long the run took.
    started_at = datetime.now(timezone.utc).isoformat()
    collectives = parse_collectives(creds)
    require_collectives(collectives)
    prepare_collectives(creds, collectives, need_ssh=False, need_snmp=True)

    clients = login_collectives(collectives, step="[1/3]")
    # A walk is read-only: only boxes that cannot answer are set aside, not those at warning.
    selected = select_appliances(clients, step="[2/3]", skip_status=APPLIANCE_SKIP_STATUS_READONLY)

    # print("DEBUG walk-inventory:", [t.label() for t in selected])
    if DEBUG:
        print(f"      DEBUG walk-inventory: selected={[t.label() for t in selected]}", file=sys.stderr)
    step_banner("[3/3]", "Check each user answers an SNMPv3 walk", f"{boxes(len(selected))}, up to {WALK_CONCURRENCY} at a time")
    # print(f"DEBUG walk-inventory: parallel={WALK_CONCURRENCY}")

    def _walk_one(target) -> None:
        """Walk one box as every user of its collective, each trying the box's addresses in order, so one dead NIC does not fail a box that answers elsewhere."""
        col = collective_for_target(target, collectives)
        users = snmp_config(col).users
        failed = walk_users(target, users)
        ok = not failed
        target.walk_ok = ok
        if ok:
            target.status = STATUS_OK
            print_result(target, f"SNMPv3 walk answered for {len(users)} user(s)")
        if DEBUG:
            print(
                f"      DEBUG walk: {target.label()} endpoints={target.walk_endpoints()!r}",
                file=sys.stderr,
            )
        if not ok:
            # Each entry carries its reason (SNMPValidator.last_error); "; " keeps them apart.
            raise RuntimeError("SNMP walk failed for user " + "; ".join(failed))

    def _walk_fail(target, exc) -> None:
        """A worker exception marks only this box failed (E10), so the other walks continue; the message names the users that got no answer."""
        target.walk_ok = False
        text = str(exc)
        human = text if "for user" in text else "No answer to the SNMPv3 walk on any address."
        fail_box(target, human, text, "E10")

    run_target_batch(selected, _walk_one, WALK_CONCURRENCY, _walk_fail)
    failed = sum(1 for t in selected if not t.walk_ok)
    # Same closing lines as the other menus: counts, then each failed box with its code.
    run_summary(selected, preview=False)
    if failed:
        # The hints once for the run, instead of a block per failed box.
        print_error("E10", f"{failed} box(es) did not answer the SNMPv3 walk", *_walk_hints(selected))

    if WRITE_RUN_REPORT or DEBUG:
        report = {
            "script": "snmp_walk",
            "started_at": started_at,
            "finished_at": datetime.now(timezone.utc).isoformat(),
            "users": {
                str(c["index"]): [
                    {"name": u.name, "auth": u.auth_name, "priv": u.priv_name, "walk_oid": u.walk_oid()}
                    for u in snmp_config(c).users
                ]
                for c in collectives
            },
            "collectives": [
                {
                    "index": int(c["index"]),
                    "fqdn": c.get("fqdn", ""),
                    "agip": c.get("agip", ""),
                    "api_username": c["api_username"],
                }
                for c in collectives
            ],
            "selected": [
                {
                    "label": t.label(),
                    "ssh_fqdn": t.ssh_fqdn,
                    "ssh_ip": t.ssh_ip,
                    "walk_endpoints": t.walk_endpoints(),
                    "walk_ok": t.walk_ok,
                    "code": t.code if t.status == STATUS_FAILED else "",
                }
                for t in selected
            ],
            "failed_count": failed,
        }
        write_json_report("walk", report)

    return 1 if failed else 0


def main() -> None:
    """Menu 2: single address or Controller inventory. Validation only; nothing is changed."""
    warn_insecure_transport()
    creds = load_credentials(CREDENTIALS_PATH)
    print("Walk mode:")
    print("  1) Single IP / FQDN")
    print("  2) Pull appliance list from Controller(s)")
    choice = prompt_choice("Select 1, 2, or Q: ", ("1", "2", "q"))
    if choice == "q":
        return
    if choice == "1":
        sys.exit(_walk_single(creds))
    sys.exit(_walk_inventory(creds))


if __name__ == "__main__":
    run_tool(main)
