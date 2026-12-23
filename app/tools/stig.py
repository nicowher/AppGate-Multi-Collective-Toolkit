"""Menu 7: STIG hardening over SSH, then reboots in sdpctl's order.

Reached via ``python app/main.py 7`` (or ``stig``) or launcher menu option 7.

The CLI part of the CEDC customization SOP (the Admin UI part, uploading and
assigning the customization, stays manual):

  1/4  API login
  2/4  Inventory and exclude table
  3/4  Read-only check on each box over SSH: what would change. A box already
       hardened is reported and left out; a box not ready (no customization,
       no banner file, unhardened by menu 3, no cz hash) fails with the reason
  4/4  After the confirm: set each differing setting and read it back
       (ssh/stig.py), then, after a second confirm, reboot the boxes that
       changed: the primary Controller, the other Controllers one at a time
       (in maintenance mode), then per-site batches (core/stig_plan.py). Each
       batch must be back (state ready, not busy, SSH answering) before the
       next; a box that does not come back stops the reboots.

Settings that changed take effect at the reboot (kernel options, modules), so
a box that changed nothing is not rebooted.
"""
import os
import socket
import sys
import threading
import time

_APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

from datetime import datetime, timezone
from typing import Callable, Dict, List

from config import (
    API_TIMEOUT,
    DEBUG,
    SSH_CONCURRENCY,
    SSH_PORT,
    STIG_DOWN_WAIT,
    STIG_MAINTENANCE_WAIT,
    STIG_MAX_UNAVAILABLE,
    STIG_POLL_MAX,
    STIG_POLL_MIN,
    STIG_READY_WAIT,
    WRITE_RUN_REPORT,
    warn_insecure_transport,
)
from core.inventory import STATUS_FAILED, STATUS_OK, STATUS_PREVIEW, Target
from core.prompts import (
    CREDENTIALS_PATH,
    collective_for_target,
    parse_collectives,
    prepare_collectives,
    require_collectives,
)
from core.reports import write_json_report
from core.run import (
    fail_box,
    login_collectives,
    preview_then_apply,
    print_result,
    report_target_fields,
    select_appliances,
    ssh_failure_code,
    ssh_failure_reason,
)
from core.stig_plan import plan_reboots
from core.ui import boxes, step_banner
from core.utils import clean_for_terminal, load_credentials, print_error, prompt_yes, resolve_with_timeout, run_tool
from ssh.client import run_ssh_batch, ssh_password_for
from ssh.prime import iter_primed_targets
from ssh.stig import StigHarden, describe, parse_result

# The Controller's ready states (sdpctl StatReady) and the one health that means "still working".
READY_STATES = ("controller_ready", "appliance_ready")
BUSY = "busy"

# Per box, from the check and the apply: setting names by result. Kept off
# Target so no other menu's report grows these fields.
_RESULTS: Dict[str, Dict[str, list]] = {}
_REBOOTS: Dict[str, str] = {}
_LOCK = threading.Lock()


def _fail(target: Target, message: str) -> None:
    """Fail-soft, like every SSH menu: a plain reason on the console, the detail in the report."""
    human = ssh_failure_reason(message)
    if not human:
        if message.startswith("STIG check stopped:"):
            human = message.split(":", 1)[1].strip()
        elif "STIG apply failed" in message or "STIG check failed" in message:
            human = message
        else:
            human = "STIG hardening failed on this appliance. The report has the reason."
    fail_box(target, human, message, ssh_failure_code(message) or "E30")


def _session(target: Target, collectives: list) -> StigHarden:
    """The SSH session for one box, with its collective's user and password."""
    col = collective_for_target(target, collectives)
    return StigHarden(col["ssh_username"], ssh_password_for(target, col))


def _check(selected: List[Target], collectives: list) -> None:
    """Step 3: read each box, nothing changed. A box with nothing to change is OK and left out of the confirm."""
    step_banner("[3/4]", "Check each box over SSH (read only)", f"{boxes(len(selected))}, up to {SSH_CONCURRENCY} at a time")

    def _one(target: Target) -> None:
        """One box in a worker: the check script, then one Plan or OK line."""
        result = parse_result(_session(target, collectives).check(target))
        with _LOCK:
            _RESULTS[target.appliance_id] = {"diff": list(result["diff"]), "same": list(result["same"])}
        if result["diff"]:
            target.status = STATUS_PREVIEW
            target.detail = "would change: " + ", ".join(describe(result["diff"]))
            print_result(target, target.detail, word="Plan")
        else:
            target.status = STATUS_OK
            target.detail = "already hardened; nothing to change"
            print_result(target, target.detail)

    pending = [t for t in selected if t.status != STATUS_FAILED]
    run_ssh_batch(iter_primed_targets(pending, collectives), _one, SSH_CONCURRENCY, lambda t, e: _fail(t, str(e)))


def _apply(confirmed: List[Target], collectives: list) -> None:
    """Step 4a: set each differing setting and read it back. Records which boxes changed (they need a reboot)."""
    step_banner("[4/4]", "Harden each box over SSH", f"{boxes(len(confirmed))}, up to {SSH_CONCURRENCY} at a time")

    def _one(target: Target) -> None:
        """One box in a worker: the apply script, then one OK line naming what changed."""
        result = parse_result(_session(target, collectives).apply(target))
        with _LOCK:
            entry = _RESULTS.setdefault(target.appliance_id, {})
            entry["changed"] = list(result["changed"])
        target.status = STATUS_OK
        changed = describe(result["changed"])
        target.detail = ("hardened: " + ", ".join(changed)) if changed else "already hardened; nothing changed"
        print_result(target, target.detail)

    run_ssh_batch(iter_primed_targets(confirmed, collectives), _one, SSH_CONCURRENCY, lambda t, e: _fail(t, str(e)))


def _ssh_answers(target: Target) -> bool:
    """True when the box's SSH port accepts a connection (no login, so nothing counts toward SSHBRUTE's logins)."""
    for host in [target.ssh_ok_host] + list(target.ssh_endpoints()):
        if not host:
            continue
        try:
            with socket.create_connection((host, SSH_PORT), timeout=5):
                return True
        except OSError:
            continue
    return False


class _Waiter:
    """Status reads for one collective's reboots: one GET /appliances/status shared by the whole batch.

    Every box in a batch used to read the whole status list on every poll; now
    the first read is kept for _STATUS_REUSE_SEC and the others take it. The
    primary Controller is the API endpoint: while it reboots every read
    fails, which is "not back yet", and its session may not survive the
    reboot, so a 401/403 logs in again.
    """

    def __init__(self, client, relogin: Callable[[], None]) -> None:
        self.client = client
        self.relogin = relogin
        self._lock = threading.Lock()
        self._at = 0.0
        self._rows: Dict[str, dict] = {}
        self._ok = False

    def _rows_now(self):
        """The status rows by appliance id, read at most once per _STATUS_REUSE_SEC; None when unreachable."""
        with self._lock:
            if time.monotonic() - self._at < _STATUS_REUSE_SEC:
                return self._rows if self._ok else None
            self._at = time.monotonic()
            try:
                self._rows = self.client.get_appliance_status()
                self._ok = True
            except Exception as exc:  # noqa: BLE001 - a Controller that is rebooting answers with anything
                self._ok = False
                if "401" in str(exc) or "403" in str(exc):
                    try:
                        self.relogin()
                    except Exception:  # noqa: BLE001 - try again at the next poll
                        pass
                # print(f"DEBUG stig wait: status read failed {type(exc).__name__}")
            return self._rows if self._ok else None

    def state(self, target: Target):
        """(state, health), or ("", "") when the Controller cannot be asked right now."""
        from api.inventory import status_state

        rows = self._rows_now()
        if rows is None:
            return "", ""
        return status_state(rows.get(str(target.appliance_id)) or {})


# Seconds one status read serves every box of a batch (well under STIG_POLL_MIN).
_STATUS_REUSE_SEC = 5


def _wait(what: str, done: Callable[[], bool], limit: int) -> bool:
    """Poll done() every STIG_POLL_MIN seconds, growing to STIG_POLL_MAX (sdpctl's backoff), up to limit seconds."""
    deadline = time.monotonic() + max(1, int(limit))
    poll = max(1, int(STIG_POLL_MIN))
    while True:
        if done():
            return True
        if time.monotonic() >= deadline:
            return False
        if DEBUG:
            print(f"      DEBUG stig: waiting for {what} ({int(deadline - time.monotonic())} s left)", file=sys.stderr)
        time.sleep(min(poll, max(1, int(deadline - time.monotonic()))))
        poll = min(max(poll, int(STIG_POLL_MAX)), poll * 2)


def _reboot_one(target: Target, session: StigHarden, waiter: _Waiter, controller: bool) -> None:
    """Reboot one box and wait until it is back. Raises with the reason when it does not go down or come back."""
    session.reboot(target)
    print(f"      {target.label()}: rebooting...", flush=True)

    def _down() -> bool:
        state, _health = waiter.state(target)
        return not _ssh_answers(target) or (state != "" and state not in READY_STATES)

    if not _wait(f"{target.label()} to go down", _down, STIG_DOWN_WAIT):
        raise RuntimeError(f"did not go down within {STIG_DOWN_WAIT} s of the reboot command")

    def _back() -> bool:
        state, health = waiter.state(target)
        if state not in READY_STATES:
            return False
        if controller and health == BUSY:
            return False
        return _ssh_answers(target)

    if not _wait(f"{target.label()} to be ready", _back, STIG_READY_WAIT):
        state, health = waiter.state(target)
        raise RuntimeError(f"not ready {STIG_READY_WAIT} s after the reboot (state {state or 'unknown'}, "
                           f"health {health or 'unknown'})")


def _maintenance(client, target: Target, enabled: bool) -> None:
    """Turn a Controller's maintenance mode on or off and wait for the change; no change id is a failure."""
    change = client.set_maintenance(target.appliance_id, enabled)
    client.wait_change(target.appliance_id, change, STIG_MAINTENANCE_WAIT)


def _reboot_box(target: Target, client, waiter: _Waiter, primary_id: str, collectives: list,
                errors: Dict[str, str], maint_left: Dict[str, str]) -> None:
    """One box in a batch worker: maintenance on (other Controllers), reboot and wait, maintenance off in a finally.

    Maintenance mode used to be turned off only when everything succeeded, so a
    failed reboot or a failed "off" step left the Controller in maintenance and
    the error only said "reboot did not complete". Now every Controller it was
    turned on for is turned off again whatever happened, and a failure to do
    so is reported on its own (maint_left).
    """
    controller = "controller" in [f.lower() for f in target.functions]
    maintenance = controller and target.appliance_id != primary_id
    turned_on = False
    try:
        if maintenance:
            _maintenance(client, target, True)
            turned_on = True
        _reboot_one(target, _session(target, collectives), waiter, controller)
        _REBOOTS[target.appliance_id] = "rebooted"
        print_result(target, "rebooted and ready")
    except Exception as exc:  # noqa: BLE001 - one box's failure stops the plan, reported by the caller
        errors[target.appliance_id] = clean_for_terminal(str(exc))[:300]
    finally:
        if turned_on:
            try:
                _maintenance(client, target, False)
            except Exception as exc:  # noqa: BLE001 - reported as its own problem below
                # print(f"DEBUG stig: maintenance off failed {type(exc).__name__}")
                maint_left[target.appliance_id] = clean_for_terminal(str(exc))[:300]


def _report_maintenance_left(batch: List[Target], maint_left: Dict[str, str]) -> None:
    """Name every Controller still in maintenance mode, and how to take it out."""
    for target in batch:
        if target.appliance_id in maint_left:
            _REBOOTS[target.appliance_id] = (_REBOOTS.get(target.appliance_id, "") + "; maintenance mode still on").lstrip("; ")
            print_error("E31", f"{target.label()}: maintenance mode is still on ({maint_left[target.appliance_id]})",
                        "Turn it off in the Admin UI (the appliance's maintenance switch) or with sdpctl appliance "
                        "maintenance disable, once the Controller is back.")


def _join_batch(workers: List[threading.Thread], batch: List[Target]) -> str:
    """Wait for a batch in short slices so Ctrl+C gets through. Returns "done", "stopped" or "abandoned".

    Thread.join() with no timeout does not let Ctrl+C through on Windows, so a
    batch (up to STIG_DOWN_WAIT + STIG_READY_WAIT) could not be stopped. A
    confirmed stop lets the boxes already rebooting finish: their wait is what
    allows maintenance mode to be turned off safely ("stopped"). A second
    Ctrl+C stops waiting for them too ("abandoned"); the caller still records
    and reports everything before the stop goes up, which a bare re-raise here
    used to skip.
    """
    from core.utils import OperatorStop

    stopped = False
    while any(w.is_alive() for w in workers):
        try:
            for w in workers:
                w.join(0.5)
        except (OperatorStop, KeyboardInterrupt):
            if stopped:
                left = [t.label() for t, w in zip(batch, workers) if w.is_alive()]
                print(f"\n      Stopped waiting. Still rebooting: {', '.join(left)}. A Controller among them may "
                      "still be in maintenance mode: check it in the Admin UI.", file=sys.stderr)
                return "abandoned"
            stopped = True
            names = ", ".join(t.label() for t, w in zip(batch, workers) if w.is_alive())
            print(f"\n      Stopping after this batch: waiting for the boxes already rebooting ({names}) to come "
                  "back, so maintenance mode can be turned off. Ctrl+C again stops waiting.", file=sys.stderr)
    return "stopped" if stopped else "done"


def _reboot_collective(targets: List[Target], client, primary_id: str, collectives: list,
                       relogin: Callable[[], None]) -> List[Target]:
    """Reboot one collective's boxes batch by batch. Returns the boxes not rebooted when it had to stop.

    Raises OperatorStop after a confirmed Ctrl+C, once the batch in progress
    has finished; the boxes of later batches are marked not rebooted first.
    """
    from core.utils import OperatorStop

    waiter = _Waiter(client, relogin)
    batches = plan_reboots(targets, primary_id, STIG_MAX_UNAVAILABLE)
    for n, batch in enumerate(batches, 1):
        names = ", ".join(t.label() for t in batch)
        print(f"\n      Batch {n} of {len(batches)}: {names}", flush=True)
        errors: Dict[str, str] = {}
        maint_left: Dict[str, str] = {}
        workers = [threading.Thread(target=_reboot_box, daemon=True,
                                    args=(t, client, waiter, primary_id, collectives, errors, maint_left))
                   for t in batch]
        for w in workers:
            w.start()
        ended = _join_batch(workers, batch)
        if ended == "abandoned":
            for t, w in zip(batch, workers):
                if w.is_alive():
                    _REBOOTS[t.appliance_id] = "still rebooting when the operator stopped waiting"
        for target in batch:
            if target.appliance_id in errors:
                _REBOOTS[target.appliance_id] = "failed: " + errors[target.appliance_id]
                print_error("E31", f"{target.label()}: reboot did not complete: {errors[target.appliance_id]}",
                            "Check the box in the Admin UI; the reboots stopped here so no other box goes down with it.")
        _report_maintenance_left(batch, maint_left)
        later = [t for b in batches[n:] for t in b]
        if ended != "done":
            for t in later:
                _REBOOTS[t.appliance_id] = "not rebooted (stopped by the operator)"
            if later:
                print("      Not rebooted (stopped): " + ", ".join(t.label() for t in later), file=sys.stderr)
            raise OperatorStop
        if errors or maint_left:
            return later
    return []


def _reboots(changed: List[Target], clients: dict, collectives: list, inventory: List[Target]) -> None:
    """Step 4b: plan, confirm, then reboot the boxes that changed, one collective at a time.

    A collective whose primary Controller cannot be identified (by name or
    address, in the whole inventory) gets no automatic Controller reboot: the
    toolkit would otherwise put the Controller it talks to into maintenance
    mode. Those Controllers are listed for a reboot by hand.
    """
    if not changed:
        print("\n      No box changed, so none needs a reboot.")
        return
    by_col: Dict[int, List[Target]] = {}
    for t in changed:
        by_col.setdefault(t.collective, []).append(t)
    print("\n      Reboot plan (the changes take effect at the reboot):")
    plans = {}
    manual: List[Target] = []
    for idx, targets in sorted(by_col.items()):
        client = clients[idx]
        primary = _primary_id([t for t in inventory if t.collective == idx] or targets, client)
        if not primary:
            ctrls = [t for t in targets if "controller" in [f.lower() for f in t.functions]]
            if ctrls:
                manual += ctrls
                targets = [t for t in targets if t not in ctrls]
                print(f"        [{idx}] the Controller this toolkit is logged in to was not found in the inventory, "
                      "so no Controller is rebooted automatically; reboot these by hand: "
                      + ", ".join(t.label() for t in ctrls))
        plans[idx] = (targets, primary)
        for n, batch in enumerate(plan_reboots(targets, primary, STIG_MAX_UNAVAILABLE), 1):
            print(f"        [{idx}] batch {n}: {', '.join(t.label() for t in batch)}")
    for t in manual:
        _REBOOTS[t.appliance_id] = "not rebooted (primary Controller not identified; reboot by hand)"
    auto = [t for targets, _p in plans.values() for t in targets]
    if not auto:
        return
    if not prompt_yes(f"\n      Reboot {boxes(len(auto))} now, batch by batch? [y/N]: "):
        print("      Not rebooted. Reboot them later; the settings take effect at the next reboot.")
        for t in auto:
            _REBOOTS[t.appliance_id] = "not rebooted (declined)"
        return
    for idx, (targets, primary) in sorted(plans.items()):
        if not targets:
            continue
        col = next(c for c in collectives if int(c["index"]) == idx)

        def _relogin(client=clients[idx], col=col) -> None:
            client.login(col["api_username"], col["api_password"])

        try:
            left = _reboot_collective(targets, clients[idx], primary, collectives, _relogin)
        except KeyboardInterrupt:
            # A stop (OperatorStop is a KeyboardInterrupt): collectives not reached get an entry too.
            for later_idx, (later_targets, _p) in sorted(plans.items()):
                if later_idx > idx:
                    for t in later_targets:
                        _REBOOTS[t.appliance_id] = "not rebooted (stopped by the operator)"
            raise
        if left:
            for t in left:
                _REBOOTS[t.appliance_id] = "not rebooted (stopped after a failed reboot)"
            print("      Not rebooted: " + ", ".join(t.label() for t in left), file=sys.stderr)
            return


def _resolve(host: str) -> set:
    """Every address a host name resolves to (an IP gives itself); empty when it does not resolve in API_TIMEOUT.

    Uses core.utils.resolve_with_timeout, the time-limited lookup SSH and SNMP
    share: a bare getaddrinfo has no limit, and this runs after the settings
    were changed, so a stuck resolver held the operator before the reboot
    confirm. Past the limit the primary Controller is not found, and
    Controllers go to the manual list.
    """
    if not host:
        return set()
    infos = resolve_with_timeout(host, None, API_TIMEOUT)
    # print(f"DEBUG stig: resolve {host!r} ok={infos is not None}")
    return {info[4][0].split("%")[0].lower() for info in (infos or [])}


def _primary_id(targets: List[Target], client) -> str:
    """The Controller the toolkit is logged in to (sdpctl FindPrimaryController). "" when none matches.

    Matched by name first (the collective FQDN or IP against a Controller's
    appliance name, admin FQDN or admin IP), then by address: a collective
    FQDN that is a DNS alias or another domain than the appliance's own name
    matched nothing, and the toolkit then put its own Controller into
    maintenance mode.
    """
    api_hosts = {h.lower() for h in (getattr(client, "fqdn", ""), getattr(client, "agip", "")) if h}
    ctrls = [t for t in targets if "controller" in [f.lower() for f in t.functions]]
    for t in ctrls:
        names = {t.hostname.lower(), (t.ssh_fqdn or "").lower(), (t.ssh_ip or "").lower()}
        if names & api_hosts:
            return t.appliance_id
    api_addrs = set().union(*(_resolve(h) for h in api_hosts)) if api_hosts else set()
    # print(f"DEBUG stig: primary by address, {len(api_addrs)} API address(es)")
    for t in ctrls:
        own = {a.split("%")[0].lower() for a in [t.ssh_ip] + list(t.ssh_ips) + list(t.self_ips) if a}
        if own & api_addrs:
            return t.appliance_id
    return ""


def _emit_report(collectives: list, selected: List[Target], *, dry_run: bool, started_at: str) -> None:
    """Run report: per box what differed, what changed and the reboot outcome. No password or hash."""
    if not (WRITE_RUN_REPORT or DEBUG):
        return
    report = {
        "script": "stig",
        "started_at": started_at,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "dry_run": dry_run,
        "collectives": [{"index": int(c["index"]), "fqdn": c.get("fqdn", ""), "api_username": c["api_username"]}
                        for c in collectives],
        "ok_count": sum(1 for t in selected if t.status == STATUS_OK),
        "failed_count": sum(1 for t in selected if t.status == STATUS_FAILED),
        "targets": [
            {
                **report_target_fields(t, hide_addresses=False),
                # Addresses in their own fields, as menu 3's report lists them.
                "ssh_fqdn": t.ssh_fqdn,
                "ssh_ip": t.ssh_ip,
                "ssh_endpoints": t.ssh_endpoints(),
                "site": t.site_name or t.site_id,
                "functions": list(t.functions),
                "settings": _RESULTS.get(t.appliance_id, {}),
                "reboot": _REBOOTS.get(t.appliance_id, ""),
            }
            for t in selected
        ],
    }
    write_json_report("stig", report)


def main() -> None:
    """Menu 7: login, inventory, read-only check, confirm, harden, then the planned reboots."""
    _RESULTS.clear()
    _REBOOTS.clear()
    warn_insecure_transport()
    creds = load_credentials(CREDENTIALS_PATH)
    collectives = parse_collectives(creds)
    require_collectives(collectives)
    prepare_collectives(creds, collectives)

    clients = login_collectives(collectives, step="[1/4]")
    # The whole inventory, not only the selection: the primary Controller must
    # be found even when it was not selected or did not change.
    inventory: List[Target] = []
    selected = select_appliances(clients, step="[2/4]", inventory_out=inventory)
    changed: List[Target] = []

    def _apply_and_reboot(confirmed: List[Target]) -> None:
        _apply(confirmed, collectives)
        changed.extend(t for t in confirmed if t.status == STATUS_OK and _RESULTS.get(t.appliance_id, {}).get("changed"))
        _reboots(changed, clients, collectives, inventory)

    preview_then_apply(
        selected,
        preview=lambda: _check(selected, collectives),
        apply=_apply_and_reboot,
        report=lambda dry, at: _emit_report(collectives, selected, dry_run=dry, started_at=at),
        prompt="Harden {boxes} now? (the reboots are confirmed separately)",
        preview_word="to harden",
    )
    if any(t.status == STATUS_FAILED for t in selected) or any(v.startswith("failed") for v in _REBOOTS.values()):
        sys.exit(1)


if __name__ == "__main__":
    run_tool(main)
