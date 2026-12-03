"""SNMP configuration (menu 1): configure SNMPv3 users, views, system info and extra lines across collectives.

Reached via ``python app/main.py 1`` or launcher menu option 1.

Configure flow is phase-aligned across collectives (finish a phase on every
selected box before the next phase) so logs stay readable and one slow site
does not interleave with another mid-step.

  0. Credentials: snmp_users / snmp_system / snmp_extra_lines are loaded and
     checked (core.snmp_model) before any login. Preview always runs; Apply is
     a later prompt
  1. Login each Controller: separate tokens; never reuse bearer across sites
  2. Inventory + exclude: API list (api/) + Target/exclude (core/inventory)
  3. engineIDType 3 via API: type-3 MAC engine IDs are stable and ESXi-friendly;
     must be API (cz-configd owns /etc/snmp/snmpd.conf)
  4. SSH engine ID: localization needs the real engine ID; the preview skips
     the snmpd restart so it does not bounce production daemons
  5. Localize keys per user: createUser stores Kul, not plaintext; each
     engine ID and each user's algorithms give different keys
  6. Push every user (createUser, view, rouser/rwuser), the system lines and the
     extra lines. Add keeps the rest of snmpd.conf; Replace rewrites it
  7. Purge persistent usmUser rows for every user (one snmpd restart per box;
     see ssh.engine: net-snmp ignores createUser for a user it already has)
  8. Walk as every user: proves each user works with its passphrases
  After preview: optional live apply on the same selection unless DRY_RUN (no re-login)
"""
import os
import sys

_APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

import platform
import time
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from api.appgate import AppGateClient, AppliancePutError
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
    ssh_failure_reason,
)
from config import (
    APPGATE_API_VERSION,
    DEBUG,
    DRY_RUN,
    SKIP_CREDENTIAL_WALK,
    ENGINE_ID_TYPE,
    ETH_IFACE,
    SNMP_RELOAD_DELAY,
    SSH_CONCURRENCY,
    WALK_CONCURRENCY,
    SUMMARY_WIDTH,
    YES_ANSWERS,
    insecure_api_enabled,
    WRITE_RUN_REPORT,
    warn_insecure_transport,
)
from core.color import caution
from core.inventory import STATUS_FAILED, STATUS_OK, STATUS_PREVIEW, Target
from core.ui import boxes, run_summary, step_banner
from core.prompts import (
    require_collectives,
    CREDENTIALS_PATH,
    _parse_collectives,
    collective_for_target,
    prepare_collectives,
    snmp_config,
)
from core.snmp_hashgen import SNMPHashGenerator
from core.snmp_model import SnmpConfig, SnmpUser
from core.snmp_validate import walk_users
from core.utils import (
    OperatorStop,
    confirm_typed_yes,
    print_unexpected_error,
    run_tool,
    HaltError,
    load_credentials,
    print_error,
)
from core.batch import run_target_batch
from core.reports import begin_replaced_run, write_json_report
from ssh.client import run_ssh_batch, ssh_password_for
from ssh.prime import iter_primed_targets
from ssh.engine import SNMPEngineFetcher


def _ok(targets: List[Target]) -> List[Target]:
    """Appliances that have not failed a previous phase (still in the run)."""
    return [t for t in targets if t.status != STATUS_FAILED]


def _fail(target: Target, message: str, code: str = "E09") -> None:
    """Mark one appliance failed and keep going (fail-soft). The report keeps the detail."""
    low = message.lower()
    # The old bare "auth" check also matched SNMP text such as "auth hash".
    human = ssh_failure_reason(message)
    if human:
        pass
    elif "walk" in low:
        human = message if "user" in low else "SNMP walk failed. Check UDP 161, the SNMP user, and leftover users on the box."
    elif "engine" in low:
        human = "Could not read the SNMP engine ID. Check sudo and the management interface."
    elif "http " in low:
        human = "The Controller rejected the SNMP change. Check the report."
    else:
        human = message
    fail_box(target, human, message, ssh_failure_code(message) or code)


# Kept free of "walk", which _fail would swap for the generic walk-failure text.
UNVERIFIED_TEXT = "not verified: the run was stopped before each user was tested; run menu 2 on this box"


def _fail_unverified(targets: List[Target]) -> None:
    """After a stop: fail each pushed box (OK) whose users were never tested (walk_ok None).

    Without this the table, the counts and the report showed such a box as OK
    although nothing proved its new SNMP users work. A box the walk already
    judged keeps its result; a box never pushed stays "not reached".
    """
    for target in targets:
        if target.status == STATUS_OK and target.walk_ok is None:
            # print(f"DEBUG snmp: {target.label()} stopped before its users were tested")
            _fail(target, UNVERIFIED_TEXT, code="E26")


def _snmp(col: dict) -> SnmpConfig:
    """The collective's SNMP configuration, loaded and checked by prepare_collectives (need_snmp=True)."""
    return snmp_config(col)


def _users_text(cfg: SnmpConfig) -> str:
    """One line naming each user with its access, level, algorithms and view size; never a passphrase."""
    parts = []
    for u in cfg.users:
        view = f"{len(u.oids)} OID(s)" if u.oids else "no view"
        parts.append(f"{u.name} ({u.access} {u.level}, {u.auth_name}/{u.priv_name}, {view})")
    return ", ".join(parts) or "(none)"


def _context(target: Target) -> Dict[str, str]:
    """Template values the toolkit knows for a box; the API adds the appliance name and site from its GET."""
    return {
        "hostname": target.ssh_fqdn or target.hostname or target.ssh_ip,
        "collective": target.collective_fqdn or str(target.collective),
    }


def _prompt_snmp_mode() -> bool:
    """True = Replace: rewrite snmpd.conf to exactly the configured users, system info and extra lines."""
    return prompt_add_or_replace(
        "",
        add_line="Add (add or update the listed users; keep everything else in snmpd.conf)",
        replace_line="Replace (snmpd.conf becomes exactly the listed users, system info and extra lines)",
    )


def _api_by_collective(
    targets: List[Target],
    clients: ClientMap,
    worker: Callable[[Target, AppGateClient], Optional[bool]],
) -> None:
    """Steps 3 and 6: call the API using the client that owns that appliance.

    PUTs to the same Controller stay sequential. Never send collective 2's
    token to collective 1's appliance id.

    The first failure stops the step for every collective. Earlier boxes are
    rolled back, and every box not reached yet is marked failed. A box left in
    its old status would go on to the SSH steps, and step 7 would purge its SNMP
    users even though it never got the new createUser lines.
    """
    by_col: Dict[int, List[Target]] = {}
    applied = []
    for t in targets:
        by_col.setdefault(t.collective, []).append(t)
    order = [t for col in sorted(by_col) for t in by_col[col]]

    def _stop_after(failed: Target) -> None:
        """First API failure in a step: roll back boxes already changed and mark the rest not changed, so a half-applied collective is not left behind."""
        rollback_prior(applied)
        done = {id(t) for t, _c in applied} | {id(failed)}
        left = [t for t in order if id(t) not in done and t.status != STATUS_FAILED]
        # print(f"DEBUG api_by_collective: stop at {failed.label()} left={[t.label() for t in left]}")
        for t in left:
            # Same code as the API step that stopped (not E09, which is the engine-ID read).
            _fail(t, f"not changed; this step stopped after {failed.label()} failed", code="E08")

    for col in sorted(by_col):
        client = clients.get(col)
        if client is None:
            for t in by_col[col]:
                _fail(t, f"no API client for collective {col}")
            continue
        for target in by_col[col]:
            try:
                # A worker that returns False changed nothing (an already pinned box),
                # so a later failure must not try to roll it back.
                if worker(target, client) is not False:
                    applied.append((target, client))
            except AppliancePutError as exc:
                _fail(target, str(exc), code="E08")
                _stop_after(target)
                return
            except Exception as exc:
                _fail(target, str(exc))
                _stop_after(target)
                return


def _print_user_warnings(collectives: list, *, replace: bool) -> None:
    """Menu 1 preview warnings per collective: a view without the system group, and (Replace) a user with no view."""
    for col in collectives:
        cfg = _snmp(col)
        tag = f"collective {col.get('index')}"
        for u in cfg.users:
            if u.misses_system():
                print(caution(f"      WARNING {tag}: {u.name}'s view does not include the system group "
                              "(1.3.6.1.2.1.1): sysName and sysUpTime will not be readable as this user; "
                              f"its walk reads .{u.walk_oid()} instead.", stream=sys.stderr), file=sys.stderr)
            if replace and not u.oids:
                print(caution(f"      WARNING {tag}: {u.name} has no OIDs listed, so Replace removes its view: "
                              f"{u.name} will read every MIB.", stream=sys.stderr), file=sys.stderr)


def main() -> None:
    """Menu 1: login, inventory, preview all 8 steps, then apply only after confirm. Each step skips boxes that failed an earlier step."""
    try:
        warn_insecure_transport()
        creds = load_credentials(CREDENTIALS_PATH)
        collectives = _parse_collectives(creds)
        require_collectives(collectives)
        # need_snmp loads snmp_users / snmp_system / snmp_extra_lines into col["snmp"]
        # (E21 on a bad value, E25 when a collective has no users).
        prepare_collectives(creds, collectives, need_snmp=True)
        if DEBUG:
            print(f"      DEBUG step0: preview first DRY_RUN={DRY_RUN} collectives={len(collectives)}", file=sys.stderr)
        for col in collectives:
            print(f"      Collective {col.get('index')} SNMP users: {_users_text(_snmp(col))}")
        hashgen = SNMPHashGenerator()

        clients = login_collectives(collectives, step="[1/8]")
        if DEBUG:
            print(f"      DEBUG step1: logged in collectives={list(clients)}", file=sys.stderr)

        print(
            "\n*** Preview — no API pin/push, no USM purge, no walk, "
            "no snmpd restart. Engine-ID read and key preview still run. ***\n",
            file=sys.stderr,
        )
        if DRY_RUN:
            print("      DRY_RUN is set in config.py — apply will not be offered.", file=sys.stderr)

        selected = select_appliances(clients, step="[2/8]")
        inventory = selected
        if DEBUG:
            print(f"      DEBUG step2: selected={[t.label() for t in selected]}", file=sys.stderr)
        replace = _prompt_snmp_mode()

        phase_args = dict(selected=selected, clients=clients, collectives=collectives, hashgen=hashgen, replace=replace)

        def _phases(dry: bool, targets: Optional[List[Target]] = None) -> None:
            """Steps 3-8 on targets (the live run gets only the confirmed boxes), then menu 1's table for every box.

            A confirmed Ctrl+C (OperatorStop) still prints the table: the boxes
            already started finished, and this table is menu 1's only closing
            summary (it runs preview_then_apply with summary=False). On a live
            run, a box the push left OK but whose users were never tested is
            failed first, so a stop before step 8 cannot read as a working box.
            """
            run_set = targets if targets is not None else selected
            try:
                _run_phases_3_to_8(dry_run=dry, **dict(phase_args, selected=run_set))
            except OperatorStop:
                if not dry and not SKIP_CREDENTIAL_WALK:
                    _fail_unverified(run_set)
                # print("DEBUG snmp: operator stop, printing the table for what finished")
                _print_summary(selected, collectives, dry_run=dry)
                raise
            _print_summary(selected, collectives, dry_run=dry)

        def _report(dry: bool, at: str) -> None:
            """Menu 1's own report shape (users, key lengths, planned actions)."""
            built = _build_run_report(
                collectives, inventory, selected, dry_run=dry, started_at=at, clients=clients, replace=replace,
            )
            if WRITE_RUN_REPORT or DEBUG:
                _emit_run_report(built)

        def _live_banner() -> None:
            """Say the live run starts, and clear the preview's walk results."""
            print("\n*** Applying config (live run) — pin, push, purge, walk. ***\n", file=sys.stderr)
            for target in selected:
                if target.status == STATUS_PREVIEW:
                    target.walk_ok = None

        def _confirm(waiting: List[Target]) -> bool:
            """Add: one y/N. Replace: y, then type YES, because it removes every line not configured (users included)."""
            answer = input(f"\n      Push SNMP config to {boxes(len(waiting))} now? [y/N]: ").strip().lower()
            if answer not in YES_ANSWERS:
                return False
            if not replace:
                return True
            # A wrong answer asks again (core.utils.confirm_typed_yes); only N, Q or Enter cancels.
            if not confirm_typed_yes("      Type YES to confirm Replace (N cancels): "):
                print("      Cancelled. Nothing was changed.")
                return False
            return True

        preview_then_apply(
            selected,
            preview=lambda: _phases(True),
            apply=lambda go: _phases(False, go),
            report=_report,
            prompt="",
            confirm=_confirm,
            before_apply=_live_banner,
            summary=False,
            dry_run_note=False,
        )

        if any(t.status == STATUS_FAILED for t in selected):
            sys.exit(1)

    except KeyboardInterrupt:
        # No message here: the menu asks "Cancel this job?" and prints the cancel
        # line only after y (run_tool prints it when menu 1 runs on its own).
        # Printing it here said "cancelled" while the question was still open.
        raise
    except HaltError:
        sys.exit(1)
    except Exception as exc:
        print_unexpected_error(exc)
        sys.exit(1)


def _run_phases_3_to_8(
    *,
    selected: List[Target],
    clients: ClientMap,
    collectives: list,
    hashgen: SNMPHashGenerator,
    dry_run: bool,
    replace: bool = False,
) -> None:
    """Steps 3-8: the preview (no change anywhere) or the live run.

    Two separate paths on purpose: one loop with dry_run branches in every step
    is the shape that once let a live run act on boxes the preview had not
    cleared. Steps 4 and 5 (engine read, key localization) are shared helpers.
    """
    if dry_run:
        _preview_phases(selected=selected, clients=clients, collectives=collectives, hashgen=hashgen, replace=replace)
    else:
        _live_phases(selected=selected, clients=clients, collectives=collectives, hashgen=hashgen, replace=replace)


def _step4_engine(selected: List[Target], collectives: list, *, restart: bool, pinned_before: Optional[set] = None) -> None:
    """Step 4: read each box's engine ID over SSH (live: restart snmpd first so engineIDType 3 applies).

    pinned_before: appliance ids step 3 found already pinned. Those are read
    without a restart, and restarted only if the engine ID is not type 3 yet.

    Each box starts as soon as its SSH address is settled. Two boxes with the
    same engine ID both fail, because keys localized to one ID would be valid
    on both.
    """
    step_banner(
        "[4/8]",
        "Read each SNMP engine ID over SSH",
        f"{boxes(len(_ok(selected)))}, up to {SSH_CONCURRENCY} at a time" + (
            "; snmpd restarts first where engineIDType was just set" if restart and pinned_before
            else "; snmpd restarts first" if restart else ""),
    )
    pinned_before = pinned_before or set()

    def _ssh_engine(target: Target) -> None:
        """Read one box's engine ID over SSH, because the localized keys depend on it."""
        if target.status == STATUS_FAILED:
            return
        col = collective_for_target(target, collectives)
        already = restart and target.appliance_id in pinned_before
        engine_id = SNMPEngineFetcher(
            col["ssh_username"], ssh_password_for(target, col)
        ).get_engine_id(target, restart_snmpd=restart and not already, restart_if_stale=already)
        if engine_id.lower().startswith("0x"):
            engine_id = engine_id[2:]
        target.engine_id = engine_id
        # The engine ID itself only with DEBUG (it stays off the console in production).
        print_result(target, f"engine ID {engine_id}" if DEBUG else "engine ID read")

    run_ssh_batch(iter_primed_targets(_ok(selected), collectives), _ssh_engine, SSH_CONCURRENCY, lambda t, e: _fail(t, str(e)))
    seen_engine: Dict[str, Target] = {}
    for target in list(_ok(selected)):
        eid = (target.engine_id or "").lower()
        if not eid:
            continue
        prior = seen_engine.get(eid)
        if prior is not None:
            _fail(target, f"engine ID matches {prior.label()}")
            _fail(prior, f"engine ID matches {target.label()}")
        else:
            seen_engine[eid] = target
    if not _ok(selected):
        print_error(
            "E09",
            "No appliances left after SSH engine-ID pass",
            "Every selected box failed SSH or engine-ID read.",
            "After FQDN+IP fail: Try a new password. Check sudo, eth0, engineIDType 3.",
        )


def _localize_user(hashgen: SNMPHashGenerator, user: SnmpUser, engine_id: str) -> Dict[str, Any]:
    """One user's keys for one engine ID, with that user's hash and cipher key length."""
    return hashgen.generate_hashes(
        user.name, user.auth, user.priv, engine_id,
        hash_algo=user.auth_info["hash"], priv_bytes=user.priv_info["bytes"], allow_weak=user.auth_info["weak"],
    )


def _step5_localize(selected: List[Target], collectives: list, hashgen: SNMPHashGenerator) -> None:
    """Step 5: localize every user's auth and priv keys to each engine ID in memory (RFC 3414); nothing is sent."""
    step_banner("[5/8]", "Localize the SNMPv3 keys to each engine ID", "in memory, RFC 3414, every user")
    for target in _ok(selected):
        cfg = _snmp(collective_for_target(target, collectives))
        target.snmp_keys = {}
        try:
            for user in cfg.users:
                data = _localize_user(hashgen, user, target.engine_id)
                target.snmp_keys[user.name] = (data["hashes"]["auth"], data["hashes"]["priv"])
        except Exception as exc:
            _fail(target, f"key localization: {exc}")
            continue
        print_result(target, f"keys localized for {len(cfg.users)} user(s)")


def _preview_phases(
    *, selected: List[Target], clients: ClientMap, collectives: list, hashgen: SNMPHashGenerator, replace: bool,
) -> None:
    """Preview of steps 3-8: plan lines only, plus the read-only engine read and key localization.

    Nothing is changed: no API pin or push, no snmpd restart, no USM purge, no
    walk. Replace also reads each box's snmpd.conf to list the lines it would
    remove. Boxes that would change end with status "preview".
    """
    n = len(_ok(selected))
    step_banner("[3/8]", f"Pin engineIDType {ENGINE_ID_TYPE} via the Controller API", boxes(n))
    for target in _ok(selected):
        client = clients.get(int(target.collective))
        try:
            pinned = client.engine_id_type3_set(target.appliance_id) if client is not None else False
        except Exception as exc:  # noqa: BLE001 - the preview stays up; the live step reads the box again
            print(f"      {target.label()}: could not read snmpd.conf ({type(exc).__name__}); planning the pin",
                  file=sys.stderr)
            pinned = False
        if pinned:
            print_result(target, f"engineIDType {ENGINE_ID_TYPE} already set; no PUT, no snmpd restart", word="Plan")
        else:
            print_result(target, f"set engineIDType {ENGINE_ID_TYPE}", word="Plan")
    _step4_engine(selected, collectives, restart=False)
    _step5_localize(selected, collectives, hashgen)
    mode = "replace" if replace else "add"
    step_banner("[6/8]", "Push the SNMP configuration through each Controller", boxes(len(_ok(selected))))
    _print_user_warnings(collectives, replace=replace)
    for target in _ok(selected):
        cfg = _snmp(collective_for_target(target, collectives))
        extras = []
        if cfg.system:
            extras.append(", ".join(cfg.system))
        if cfg.extra:
            extras.append(f"{len(cfg.extra)} extra line(s)")
        tail = f"; {'; '.join(extras)}" if extras else ""
        print_result(target, f"{mode} {len(cfg.users)} user(s): {', '.join(u.name for u in cfg.users)}{tail}", word="Plan")
        if replace:
            client = clients.get(int(target.collective))
            try:
                removed = client.plan_snmp_config(cfg, _context(target), appliance_id=target.appliance_id, replace=True) \
                    if client is not None else []
            except Exception as exc:  # noqa: BLE001 - the preview stays up for the other boxes
                # Without the current snmpd.conf the lines Replace would remove are
                # unknown. Before, the preview said "remove: nothing" and the
                # Replace could be confirmed; the box is now left out of the run.
                # print(f"DEBUG snmp: replace preview read failed for {target.label()}: {type(exc).__name__}")
                _fail(target, f"could not read the current snmpd.conf ({type(exc).__name__}), so the lines Replace "
                              "would remove are unknown; this box is left out. Run menu 1 again, or use Add",
                      code="E27")
                continue
            for line in removed:
                print(caution(f"            remove: {line}", stream=sys.stdout))
            if not removed:
                print("            remove: nothing")
        if DEBUG:
            print(f"      DEBUG {target.label()}: engine={target.engine_id or '?'}", file=sys.stderr)
        target.status = STATUS_PREVIEW
    step_banner("[7/8]", "Clear the old SNMP key rows over SSH", f"{boxes(len(_ok(selected)))}, up to {SSH_CONCURRENCY} at a time")
    for target in _ok(selected):
        names = ", ".join(u.name for u in _snmp(collective_for_target(target, collectives)).users)
        # Replace clears every user's saved rows (only the configured users are recreated).
        line = (f"clear saved usmUser rows for all users; recreate {names}" if replace
                else f"clear old usmUser rows for {names}")
        print_result(target, line, word="Plan")
    step_banner("[8/8]", "Check each user answers an SNMPv3 walk", f"{boxes(len(_ok(selected)))}, up to {WALK_CONCURRENCY} at a time")
    for target in _ok(selected):
        if SKIP_CREDENTIAL_WALK:
            print_result(target, "walk skipped (SKIP_CREDENTIAL_WALK)", word="Skip")
        else:
            users = _snmp(collective_for_target(target, collectives)).users
            plan = ", ".join(f"{u.name} .{u.walk_oid()}" for u in users)
            print_result(target, f"walk {plan}", word="Plan")
            if DEBUG:
                print(f"      DEBUG walk endpoints={target.walk_endpoints()!r}", file=sys.stderr)
        target.walk_ok = None


def _live_phases(
    *, selected: List[Target], clients: ClientMap, collectives: list, hashgen: SNMPHashGenerator, replace: bool,
) -> None:
    """Live steps 3-8: pin, read the engine ID after an snmpd restart, localize, push, purge, walk.

    Each step acts only on boxes not failed so far; a box whose push failed or
    was rolled back is not purged.
    """
    step_banner("[3/8]", f"Pin engineIDType {ENGINE_ID_TYPE} via the Controller API", boxes(len(_ok(selected))))

    # Boxes already pinned: no PUT here, no restart in step 4 unless the engine ID is stale.
    pinned_before: set = set()

    def _pin(target: Target, client: AppGateClient) -> bool:
        """Step 3: pin engineIDType 3 so step 4 reads the MAC-based engine ID the keys are localized to. False: already pinned, nothing sent."""
        if client.ensure_engine_id_type3(target.appliance_id):
            print_result(target, f"engineIDType {ENGINE_ID_TYPE} set")
            return True
        pinned_before.add(target.appliance_id)
        print_result(target, f"engineIDType {ENGINE_ID_TYPE} already set")
        return False

    _api_by_collective(_ok(selected), clients, _pin)
    if any(t.appliance_id not in pinned_before for t in _ok(selected)):
        # Only a PUT needs cz-configd to rewrite snmpd.conf before step 4.
        time.sleep(SNMP_RELOAD_DELAY)
    _step4_engine(selected, collectives, restart=True, pinned_before=pinned_before)
    _step5_localize(selected, collectives, hashgen)

    step_banner("[6/8]", "Push the SNMP configuration through each Controller", boxes(len(_ok(selected))))
    # Appliance ids whose PUT succeeded. Step 7 purges only these, so a box that
    # was never pushed keeps its existing SNMP users.
    pushed: set = set()
    mode = "replace" if replace else "add"
    if replace:
        begin_replaced_run()

    def _push(target: Target, client: AppGateClient) -> None:
        """Step 6: write every user, the system lines and the extra lines through the Controller. Only boxes recorded here are purged in step 7."""
        cfg = _snmp(collective_for_target(target, collectives))
        removed = client.push_snmp_config(
            cfg, target.snmp_keys, _context(target),
            appliance_id=target.appliance_id, replace=replace, snapshot_label=target.label(),
        )
        target.status = STATUS_OK
        pushed.add(target.appliance_id)
        note = f"; removed {len(removed)} other line(s)" if replace and removed else ""
        print_result(target, f"{len(cfg.users)} SNMP user(s) ({mode}){note}")

    _api_by_collective(_ok(selected), clients, _push)

    step_banner("[7/8]", "Clear the old SNMP key rows over SSH", f"{boxes(len(_ok(selected)))}, up to {SSH_CONCURRENCY} at a time")

    def _ssh_purge(target: Target) -> None:
        """Step 7: clear the old persistent USM rows so snmpd recreates every user with its new key, then drop the localized keys from the API copy."""
        col = collective_for_target(target, collectives)
        users = _snmp(col).users
        SNMPEngineFetcher(col["ssh_username"], ssh_password_for(target, col)).purge_persistent_users(
            target,
            [(u.name, target.snmp_keys.get(u.name, ("", ""))[0]) for u in users],
            # Replace keeps only the configured users, so the other users' saved key rows go too.
            drop_others=replace,
        )
        client = clients.get(int(target.collective))
        if client is not None:
            client.strip_localized_keys([u.name for u in users], appliance_id=target.appliance_id)
        # One line once both parts are done: rows cleared on the box, keys off the API copy.
        print_result(target, "old key rows cleared; new keys active")

    # A rolled-back box is failed, so _ok drops it even though its id is in pushed.
    purge_set = [t for t in _ok(selected) if t.appliance_id in pushed]
    run_ssh_batch(purge_set, _ssh_purge, SSH_CONCURRENCY, lambda t, e: _fail(t, str(e)))

    step_banner("[8/8]", "Check each user answers an SNMPv3 walk", f"{boxes(len(_ok(selected)))}, up to {WALK_CONCURRENCY} at a time")
    if SKIP_CREDENTIAL_WALK:
        for target in _ok(selected):
            print_result(target, "walk skipped (SKIP_CREDENTIAL_WALK)", word="Skip")
            target.walk_ok = None
        return
    time.sleep(SNMP_RELOAD_DELAY)

    def _walk_one(target: Target) -> None:
        """Step 8: walk as every user with its passphrases. This is the real test that each user works."""
        users = _snmp(collective_for_target(target, collectives)).users
        # Retries stay on here: right after the push the Controller may still be
        # reloading snmpd, so "unknown user" can be a moment early, not final.
        failed = walk_users(target, users, stop_on_usm=False)
        target.walk_ok = not failed
        if failed:
            # The batch's failure handler prints the one Failed line (E10), with each user's reason.
            raise RuntimeError("SNMP walk failed for user " + "; ".join(failed))
        print_result(target, f"SNMPv3 walk answered for {len(users)} user(s)")

    run_target_batch(
        _ok(selected),
        _walk_one,
        WALK_CONCURRENCY,
        lambda t, e: _fail(t, str(e), code="E10"),
    )


def _print_summary(selected: List[Target], collectives: list, *, dry_run: bool) -> None:
    """End-of-run table per collective: its users, then each box (preview, ok or failed)."""
    print("\n" + "=" * SUMMARY_WIDTH)
    # dry_run here means "the preview pass". The DRY_RUN setting is a separate
    # switch; naming it on every preview read as if that setting were on.
    print("Preview (nothing applied yet)" if dry_run else "Configuration Summary")
    print("=" * SUMMARY_WIDTH)
    if dry_run and DRY_RUN:
        print("Mode:     DRY_RUN setting is on (apply will not be offered)")
    by_index = {int(c["index"]): c for c in collectives}
    current_col: Optional[int] = None
    for target in selected:
        if target.collective != current_col:
            current_col = target.collective
            col = by_index.get(int(current_col)) or {}
            print(f"  --- collective {current_col}: {_users_text(_snmp(col))} ---")
        state = target.status.upper()
        extra = target.error
        if DEBUG:
            extra = target.engine_id or target.error
        host = target.ssh_fqdn or target.ssh_ip
        tail = f" {extra}" if extra else ""
        print(f"  [{state:<7}] {target.label():<32} {host:<22}{tail}")
    print("=" * SUMMARY_WIDTH)
    # The table above lists every box, so only the counts are added here.
    run_summary(selected, preview=dry_run, list_failed=False)


def _build_run_report(
    collectives: List[Dict[str, Any]],
    inventory: List[Target],
    selected: List[Target],
    *,
    dry_run: bool,
    started_at: str,
    clients: Optional[ClientMap] = None,
    replace: bool = False,
) -> Dict[str, Any]:
    """Structured end-of-run report. No passphrases, tokens, or localized keys (lengths only).

    replace: menu 1 Replace mode. The planned purge then names all users, because
    step 7 clears every user's saved rows, not only the configured ones.

    The API version is the one each Controller negotiated at login. Collectives
    can run different releases, so the config default is only the fallback.
    """
    finished_at = datetime.now(timezone.utc).isoformat()
    versions: Dict[int, str] = {}
    for c in collectives:
        idx = int(c["index"])
        client = (clients or {}).get(idx)
        versions[idx] = str(getattr(client, "api_version", "") or APPGATE_API_VERSION)
    distinct = sorted(set(versions.values()))
    report: Dict[str, Any] = {
        "script": "snmp_credentials",
        "started_at": started_at,
        "finished_at": finished_at,
        "dry_run": dry_run,
        "mode": "replace" if replace else "add",
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "collectives": [
            {
                "index": int(c["index"]),
                "api_username": c["api_username"],
                "api_version": versions[int(c["index"])],
                "snmp_users": [
                    {"name": u.name, "access": u.access, "level": u.level, "auth": u.auth_name, "priv": u.priv_name,
                     "oid_count": len(u.oids), "walk_oid": u.walk_oid()}
                    for u in _snmp(c).users
                ],
                "snmp_system_keys": sorted(_snmp(c).system),
                "snmp_extra_line_count": len(_snmp(c).extra),
            }
            for c in collectives
        ],
        "api_version": distinct[0] if len(distinct) == 1 else "mixed",
        "insecure_api": insecure_api_enabled(),
        "config": {
            "engine_id_type": ENGINE_ID_TYPE,
            "eth_iface": ETH_IFACE,
            "ssh_concurrency": SSH_CONCURRENCY,
            "reload_delay": SNMP_RELOAD_DELAY,
            "dry_run": dry_run,
            "skip_credential_walk": SKIP_CREDENTIAL_WALK,
        },
        "inventory_count": len(inventory),
        "selected_count": len(selected),
        "ok_count": sum(1 for t in selected if t.status == STATUS_OK),
        "preview_count": sum(1 for t in selected if t.status == STATUS_PREVIEW),
        "failed_count": sum(1 for t in selected if t.status == STATUS_FAILED),
        "targets": [],
    }
    by_index = {int(c["index"]): c for c in collectives}
    for t in selected:
        users = _snmp(by_index.get(int(t.collective)) or {}).users
        entry: Dict[str, Any] = {
            "collective": t.collective,
            "appliance_id": t.appliance_id,
            "functions": t.functions,
            "health": t.health,
            "engine_id": t.engine_id if DEBUG else "",
            "engine_id_len": len(t.engine_id),
            # Key lengths only: the keys are localized secrets.
            "key_lengths": {name: [len(a), len(p)] for name, (a, p) in t.snmp_keys.items()},
            # No label here: this report leaves hostnames out, and addresses in
            # the failure text are replaced by their position.
            **report_target_fields(t, label=False),
            "walk_ok": t.walk_ok,
        }
        if dry_run and t.status == STATUS_FAILED:
            # A box that failed in the preview is skipped by the live run, so the
            # report must not list changes for it. error holds no secret.
            entry["planned_actions"] = [f"skipped: {entry['error'] or 'failed in preview'}"]
        elif dry_run:
            names = ", ".join(u.name for u in users)
            entry["planned_actions"] = [
                f"engineIDType {ENGINE_ID_TYPE}",
                f"{'replace snmpd.conf with' if replace else 'add or update'} users {names} (localized keys)",
                (f"purge persistent usmUser rows for all users (recreate {names})" if replace
                 else f"purge persistent usmUser rows for {names}"),
                # Positions, not names: this report leaves hostnames out (the console has them).
                f"walk as each user on {', '.join(f'address {i}' for i in range(1, len(t.walk_endpoints()) + 1)) or 'no address'}",
            ]
        report["targets"].append(entry)
    return report


def _emit_run_report(report: Dict[str, Any]) -> None:
    """Write reports/run-*.json or dryrun-*.json. Console dump only if DEBUG."""
    prefix = "dryrun" if report.get("dry_run") else "run"
    write_json_report(prefix, report)


if __name__ == "__main__":
    run_tool(main)
