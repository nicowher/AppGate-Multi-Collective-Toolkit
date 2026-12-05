"""ACAS scan prep — temporary unharden / restore via cz-configd.

Reached via ``python app/main.py 3`` (or ``acas``, ``harden``, ``unharden``) or launcher menu option 3
(``python app/main.py unharden`` / ``harden``).

Steps:
  1/3  API login (inventory only — do not PUT appliance JSON)
  2/3  Same exclude table as SNMP credentials / walk
  3/3  SSH overlay on the session address. Unharden: SSHBRUTE, cz-config nopasswd,
       drop-in, ssh_confirm.sh TTY guard. Harden: restore backups, nopasswd
       false, nohup restart cz-configd (SSH drop otherwise).

Why SSH not API: persisting those changes via PUT would make unharden the
source of truth and fail STIG after the scan window.
"""
import os
import sys

_APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

from datetime import datetime, timezone
from typing import List

from core.run import (
    preview_then_apply,
    login_collectives,
    print_result,
    fail_box,
    report_target_fields,
    select_appliances,
    ssh_failure_code,
    ssh_failure_reason,
)
from config import (
    ACAS_CZCONFIGD_UNIT,
    DEBUG,
    SSH_CONCURRENCY,
    WRITE_RUN_REPORT,
    warn_insecure_transport,
)
from core.inventory import STATUS_FAILED, STATUS_OK, STATUS_PREVIEW, Target
from core.ui import boxes, step_banner
from core.prompts import (
    require_collectives,
    CREDENTIALS_PATH,
    _parse_collectives,
    collective_for_target,
    prepare_collectives,
)
from core.utils import load_credentials, prompt_choice, run_tool
from core.reports import write_json_report
from ssh.acas import AcasPrep
from ssh.client import run_ssh_batch, ssh_password_for
from ssh.prime import iter_primed_targets


def _fail(target: Target, message: str) -> None:
    """Fail-soft. Console is human; the report keeps the detail so the reason survives without DEBUG.

    The detail is the SSH or script error: step names, error kind, and the box
    label. It holds no password and is capped at SSH_LOG_PREVIEW characters.
    """
    low = message.lower()
    human = ssh_failure_reason(message)
    if human:
        pass
    elif "acas script failed" in low:
        human = "The ACAS script stopped at a step. The report lists the steps that ran."
    elif "cz-configd" in low:
        # Harden raises "cz-configd was not active ..." or "cz-configd failed after harden".
        human = "cz-configd did not come back after harden. Check the service on the box."
    else:
        human = "ACAS prep failed on this appliance. The report has the reason."
    fail_box(target, human, message, ssh_failure_code(message) or "E14")


def _mode_from_argv() -> str:
    """Command-line mode (1/unharden, 2/harden) so the menu can be skipped."""
    if len(sys.argv) < 2:
        return ""
    raw = sys.argv[1].strip().lower()
    if raw in ("1", "unharden", "deharden"):
        return "unharden"
    if raw in ("2", "harden", "reharden"):
        return "harden"
    return ""


def _prompt_mode() -> str:
    """Unharden or harden. The command line wins; otherwise ask."""
    mode = _mode_from_argv()
    if mode:
        return mode
    print("ACAS scan prep:")
    print("  1) Unharden  (iptables SSHBRUTE, sudo NOPASSWD, banner TTY skip)")
    print(f"  2) Harden    (remove overlay, restart {ACAS_CZCONFIGD_UNIT})")
    choice = prompt_choice("Select 1, 2, or Q: ", ("1", "2", "q"))
    if choice == "q":
        print("      Cancelled.")
        raise SystemExit(0)
    return "unharden" if choice == "1" else "harden"


# Harden markers that mean something on the box was changed back. With none of
# them in the output the box was already hardened.
HARDEN_CHANGE_MARKERS = (
    "STEP_DROPIN_REMOVED",
    "STEP_IPTABLES_RESTORED",
    "STEP_BANNER_RESTORED",
    "STEP_SUDOERS_RESTORED",
    "STEP_SUDOERS_OK",
    "STEP_SCAP_DIR_REMOVED",
    # Printed only when nopasswd was true and the script set it back.
    "STEP_CZCONFIG_NOPASSWD_FALSE",
)


# What each change marker did, for the result line. A step that found the box
# already in place prints an ALREADY marker instead, so it is not listed.
UNHARDEN_CHANGES = (
    ("STEP_CZCONFIG_NOPASSWD_TRUE", "cz-config nopasswd on"),
    ("STEP_SUDOERS_DROPIN_OK", "sudo drop-in written"),
    ("STEP_SUDOERS_OK", "sudoers block written"),
    ("STEP_SCAP_DIR_OK", "SCAP folder created"),
    ("STEP_BANNER_OK", "banner TTY skip added"),
    ("STEP_IPTABLES_OK", "SSHBRUTE opened"),
)
HARDEN_CHANGES = (
    ("STEP_DROPIN_REMOVED", "sudo drop-in removed"),
    ("STEP_CZCONFIG_NOPASSWD_FALSE", "cz-config nopasswd off"),
    ("STEP_IPTABLES_RESTORED", "SSHBRUTE rules restored"),
    ("STEP_BANNER_RESTORED", "banner restored"),
    ("STEP_SUDOERS_RESTORED", "sudoers restored"),
    ("STEP_SUDOERS_OK", "sudoers block removed"),
    ("STEP_SCAP_DIR_REMOVED", "SCAP folder removed"),
)


def _verdict(mode: str, text: str) -> str:
    """The box's result line from the script's markers: "already ..." only when no step changed anything.

    Before, unharden said "already unhardened" whenever an earlier saved rule
    copy existed, even when this run had just written the banner skip, and a
    changed box only said "unhardened"/"hardened again". Now every change this
    run made is named, so the run record matches what happened on the box.
    """
    words = [ln.split()[0] for ln in (text or "").splitlines() if ln.strip()]
    table = UNHARDEN_CHANGES if mode == "unharden" else HARDEN_CHANGES
    done = []
    for marker, label in table:
        if marker in words and label not in done:
            done.append(label)
    if mode == "unharden":
        if not done:
            kept = "; saved firewall rules kept" if "STEP_IPTABLES_SAVED_KEPT" in words else ""
            return f"already unhardened; nothing changed{kept}"
        return "unhardened for the ACAS scan: " + ", ".join(done)
    if not done and _already_hardened(text):
        return "already hardened; nothing to restore"
    return "hardened again: " + (", ".join(done) or "settings re-applied")


def _already_hardened(text: str) -> bool:
    """True when harden changed nothing.

    The script's own verdict decides: it prints STEP_CZCONFIGD_RESTART_SKIP only
    when no step changed anything (nopasswd included, which it reads before
    setting). Before, a box where only nopasswd was set back read as already
    hardened. A change marker still wins, so a script and this list cannot
    disagree in the "already" direction. Word-matched, so STEP_SUDOERS_OK is not
    found inside another marker.
    """
    words = {ln.split()[0] for ln in (text or "").splitlines() if ln.strip()}
    # print(f"DEBUG acas: harden markers={sorted(w for w in words if w.startswith('STEP_'))}")
    if any(m in words for m in HARDEN_CHANGE_MARKERS):
        return False
    return "STEP_CZCONFIGD_RESTART_SKIP" in words


def _summarize_output(text: str) -> str:
    """Short step list for the result line, so the operator sees what ran without the whole script output."""
    hits = []
    for token in (
        "STEP_IPTABLES_OK",
        "STEP_IPTABLES_SKIP",
        # Unharden found rules saved by an earlier run and did not overwrite them.
        "STEP_IPTABLES_SAVED_KEPT",
        # Harden found no saved copy and no unharden ACCEPT: already hardened.
        "STEP_IPTABLES_ALREADY",
        "STEP_SUDOERS_OK",
        "STEP_SUDOERS_DROPIN_OK",
        "STEP_SUDOERS_ALREADY",
        "STEP_SUDOERS_DROPIN_ALREADY",
        "STEP_CZCONFIG_NOPASSWD_TRUE",
        "STEP_BANNER_OK",
        "STEP_BANNER_ALREADY",
        "STEP_SCAP_DIR_OK",
        "STEP_SCAP_DIR_ALREADY",
        "STEP_BANNER_SKIP",
        # Harden markers: what was put back, and what was already in place.
        "STEP_DROPIN_REMOVED",
        "STEP_CZCONFIG_NOPASSWD_FALSE",
        "STEP_CZCONFIG_NOPASSWD_ALREADY",
        "STEP_CZCONFIGD_RESTART_SKIP",
        "STEP_IPTABLES_RESTORED",
        "STEP_IPTABLES_RESTORE_SKIP",
        "STEP_BANNER_RESTORED",
        "STEP_SUDOERS_RESTORED",
        "STEP_SCAP_DIR_REMOVED",
        "STEP_HARDEN_DONE",
        "STEP_UNHARDEN_DONE",
    ):
        if token in text:
            hits.append(token.replace("STEP_", "").lower())
    return ",".join(hits) if hits else (text.strip().splitlines()[-1] if text.strip() else "ok")


def _emit_report(
    mode: str,
    collectives: list,
    selected: List[Target],
    *,
    dry_run: bool,
    started_at: str,
) -> None:
    """Run report without passwords. Written even after a partial run, so the operator can see which boxes changed."""
    if not (WRITE_RUN_REPORT or DEBUG):
        return
    report = {
        "script": "acas",
        "mode": mode,
        "started_at": started_at,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "dry_run": dry_run,
        "collectives": [
            {
                "index": int(c["index"]),
                "fqdn": c.get("fqdn", ""),
                "agip": c.get("agip", ""),
                "api_username": c["api_username"],
            }
            for c in collectives
        ],
        "ok_count": sum(1 for t in selected if t.status == STATUS_OK),
        "preview_count": sum(1 for t in selected if t.status == STATUS_PREVIEW),
        "failed_count": sum(1 for t in selected if t.status == STATUS_FAILED),
        "targets": [
            {
                **report_target_fields(t, hide_addresses=False),
                "ssh_fqdn": t.ssh_fqdn,
                "ssh_ip": t.ssh_ip,
                "ssh_endpoints": t.ssh_endpoints(),
            }
            for t in selected
        ],
    }
    write_json_report("acas-" + mode, report)


def _preview(selected: List[Target], mode: str) -> None:
    """Step 3 preview: one Plan line per box, nothing sent."""
    verb = "Unharden" if mode == "unharden" else "Harden"
    step_banner("[3/3]", f"{verb} each box over SSH", f"{boxes(len(selected))}, up to {SSH_CONCURRENCY} at a time")
    if mode == "unharden":
        plan = "where not done yet: cz-config nopasswd, sudo drop-in, banner TTY skip, open SSHBRUTE"
    else:
        plan = f"where not done yet: nopasswd off, restore backups, remove drop-in, restart {ACAS_CZCONFIGD_UNIT}"
    for target in selected:
        if target.status == STATUS_FAILED:
            continue
        print_result(target, plan, word="Plan")
        target.status = STATUS_PREVIEW


def _apply_live(confirmed: List[Target], collectives: list, mode: str) -> None:
    """Step 3 live: run the script on each confirmed box, each starting as soon as its SSH address is settled.

    Kept apart from the preview on purpose: one function with dry-run branches is
    the shape that let other menus act on boxes the confirm had not covered.
    """
    verb = "Unharden" if mode == "unharden" else "Harden"
    step_banner("[3/3]", f"{verb} each box over SSH", f"{boxes(len(confirmed))}, up to {SSH_CONCURRENCY} at a time")

    def _one(target: Target) -> None:
        """One box in a worker thread: unharden or harden, and record a plain failure reason instead of raising, so other boxes continue."""
        col = collective_for_target(target, collectives)
        session = AcasPrep(col["ssh_username"], ssh_password_for(target, col))
        if mode == "unharden":
            out = session.unharden(target)
        else:
            out = session.harden(target)
        target.status = STATUS_OK
        line = _verdict(mode, out)
        # The report keeps the same line: a change used to leave detail empty.
        target.detail = line
        # print(f"DEBUG acas {target.label()}: {line}")
        print_result(target, line)
        if DEBUG:
            print(f"      {target.label()}: {_summarize_output(out)}")
            for ln in out.splitlines():
                if ln.startswith("STEP_"):
                    print(f"        {ln}")

    # Boxes are handed over as their address is settled; a box with no answering
    # address or a refused host key is never yielded, so it gets no SSH.
    run_ssh_batch(iter_primed_targets(confirmed, collectives), _one, SSH_CONCURRENCY, lambda t, e: _fail(t, str(e)))


def main() -> None:
    """Menu 3: login, inventory and exclude, preview, confirm, then apply and report."""
    warn_insecure_transport()
    creds = load_credentials(CREDENTIALS_PATH)
    collectives = _parse_collectives(creds)
    require_collectives(collectives)
    prepare_collectives(creds, collectives)

    mode = _prompt_mode()
    # print(f"DEBUG acas: mode={mode} argv={sys.argv!r}")
    if DEBUG:
        print(f"      DEBUG acas: mode={mode} collectives={len(collectives)}", file=sys.stderr)

    clients = login_collectives(collectives, step="[1/3]")
    selected = select_appliances(clients, step="[2/3]")
    # The STIG note is printed once, right before the change (before_apply);
    # it also used to print here, before the preview.
    def _stig_note() -> None:
        """Unharden weakens STIG until harden runs again; say it right before the change."""
        if mode in ("unharden", "deharden"):
            print("This weakens STIG until you harden again.", file=sys.stderr)

    preview_then_apply(
        selected,
        preview=lambda: _preview(selected, mode),
        apply=lambda go: _apply_live(go, collectives, mode),
        report=lambda dry, at: _emit_report(mode, collectives, selected, dry_run=dry, started_at=at),
        prompt=f"{mode.capitalize()} {{boxes}} now?",
        before_apply=_stig_note,
        preview_word="to run (each box's state is read when it runs)",
    )

    if any(t.status == STATUS_FAILED for t in selected):
        sys.exit(1)


if __name__ == "__main__":
    run_tool(main)
