"""Shared login, inventory, add/replace prompt, and result lines.

Tools pass step banners ([1/4], [2/8], …). One AppGateClient per collective.
"""
from __future__ import annotations

import re
import sys
import threading
from typing import Any, Callable, Dict, List, Optional, Tuple

from api.appgate import AppGateClient
from config import API_LOGIN_CONCURRENCY, APPGATE_ADMIN_PORT, SSH_LOG_PREVIEW
from core.color import fail as color_fail
from core.color import ok as color_ok
from core.inventory import STATUS_FAILED, STATUS_PENDING, STATUS_PREVIEW, Target, mark_label_collisions, prompt_exclusions
from core.utils import (
    HaltError,
    OperatorStop,
    clean_for_terminal,
    debug_log,
    halt,
    print_error,
    prompt_choice,
    prompt_yes,
)
from core.ui import step_banner

ClientMap = Dict[int, AppGateClient]


def ssh_failure(message: str) -> Tuple[str, str]:
    """(code, plain message) for an SSH failure text, or ("", "") when it is not one.

    One list for both, so the code and the wording cannot disagree (they used to
    be two functions with their own keyword lists). It reads the kind tags
    _with_ssh_endpoints puts in its message ("(auth)", "(network)") and the
    words ssh.client.ssh_failure_kind uses, so an unrelated word such as
    snmp_auth cannot match. Order matters: the most specific case first.
    """
    from ssh.client import SSH_FAILURE_WORDS

    low = (message or "").lower()
    word = next((w for w in SSH_FAILURE_WORDS if w.lower() in low), "")
    # print(f"DEBUG failure: {low[:80]!r} word={word!r}")
    if "(cnsa)" in low or "no cnsa-grade" in low or "below the cnsa minimum" in low or "cnsa_strict is on" in low:
        return "E18", "This box offers no CNSA-grade SSH algorithm or host key, and CNSA_STRICT is on."
    if "no ssh address answered" in low:
        tail = f" ({word})" if word else ""
        return "E07", f"No SSH address for this box answered{tail}. Check port 22 and SSHBRUTE on the box."
    if "getaddrinfo" in low or "(no dns)" in low:
        return "", "Hostname does not resolve. Use the SSH IP or fix DNS."
    if "(auth)" in low or "auth failed" in low:
        return "", "SSH login failed. Check username and password."
    if "(hostkey)" in low or "host key" in low:
        return "E07", "SSH host key did not match or was not accepted."
    if "(network)" in low or "timed out" in low or "timeouterror" in low:
        return "", f"Could not reach the box over SSH ({word or 'timed out or no route'}). SSHBRUTE may be rate-limiting this computer."
    return "", ""


def ssh_failure_reason(message: str) -> str:
    """Plain-language reason for an SSH failure, or empty when the message is not one (see ssh_failure)."""
    return ssh_failure(message)[1]


def ssh_failure_code(message: str) -> str:
    """E18, E07 or "" for an SSH failure text (see ssh_failure); a tool's own code applies when empty."""
    return ssh_failure(message)[0]


def _hide_addresses(target: Target, text: str) -> str:
    """Replace this box's SSH addresses in report text with their position (address 1, 2, ...).

    The failure text names every address tried ("No SSH address answered: <host>
    (timed out), <ip> ..."), which would put site hostnames and IPs into a report
    that otherwise leaves them out. The console keeps the full text. Longest
    first, whole tokens only, so 192.0.2.1 never eats part of 192.0.2.10.
    """
    if not text:
        return text
    addrs = [a for a in target.ssh_endpoints() if a]
    pos = {a: i for i, a in enumerate(addrs, 1)}
    for addr in sorted(pos, key=len, reverse=True):
        text = re.sub(
            r"(?<![\w.:-])" + re.escape(addr) + r"(?![\w-]|\.\w|:[0-9a-fA-F]{1,4}:[0-9a-fA-F:])",
            f"address {pos[addr]}",
            text,
        )
    # print(f"DEBUG report: hid {len(pos)} address(es) for {target.label()}")
    return text


def report_target_fields(target: Target, *, label: bool = True, hide_addresses: bool = True) -> Dict[str, Any]:
    """Per-box fields every tool's report shares: label, status, error, detail.

    One place, so a new common field is one edit instead of one per tool. A tool
    adds its own fields to the returned dict. hide_addresses=False is for a
    report that already lists the box's addresses in their own fields (menus 3
    and 4), where hiding them in the error text would hide nothing.
    """
    out: Dict[str, Any] = {}
    if label:
        out["label"] = target.label()
    error, detail = target.error, target.detail
    if hide_addresses:
        error, detail = _hide_addresses(target, error), _hide_addresses(target, detail)
    # The code is written for a failed box, and for a box left "not reached"
    # with one (an operator stop after the confirm sets E26 there); a stale code
    # on any other status is not shown.
    code = target.code if target.status in (STATUS_FAILED, STATUS_PENDING) else ""
    out.update(status=target.status, code=code, error=error, detail=detail)
    return out


def fail_box(target: Target, human: str, message: str, code: str = "") -> None:
    """Mark a box failed and show it: record, one Failed line, and with DEBUG the technical detail.

    Every tool's _fail used to repeat these three steps; only the wording each
    tool picks for human is its own. The detail never holds a password
    (callers pass exception text).
    """
    import config as _config

    record_failure(target, human, message, code)
    print_result(target, human, ok=False)
    # Skipped when the detail is the Failed line's own text: it only repeated it.
    if getattr(_config, "DEBUG", False) and (message or "").strip() != (human or "").strip():
        print(f"      Details: {target.code} {message}".rstrip(), file=sys.stderr)


def record_failure(target: Target, human: str, message: str, code: str = "") -> None:
    """Mark one box failed. error is for the operator; detail keeps the technical reason for the report.

    detail is the SSH or API error text (error kind, step names, box label),
    capped at SSH_LOG_PREVIEW. It holds no password: callers pass exception text,
    which never includes the secrets sent to the box. code (core.errors) is
    shown on the Failed line and kept in the report, so a box failure can be
    looked up in the error table without DEBUG.
    """
    target.status = STATUS_FAILED
    target.error = human
    target.detail = (message or "")[:SSH_LOG_PREVIEW]
    target.code = code or target.code


def rollback_prior(done: list) -> None:
    """A later PUT failed. Restore earlier boxes from the in-memory pre-PUT copy, then stop."""
    for target, client in reversed(done):
        try:
            client.restore_noted(target.appliance_id)
            target.status = STATUS_FAILED
            target.error = "rolled back after a later appliance failed"
            # A detail written on success (menu 6's slot counts) would read as current.
            if target.detail:
                target.detail = f"rolled back; the change had been: {target.detail}"
            print(f"      {target.label()}: rolled back", file=sys.stderr)
        except Exception as exc:
            target.status = STATUS_FAILED
            target.error = f"rollback failed; this box stayed changed: {exc}"
            print(
                f"      {target.label()}: rollback failed; left changed ({exc})",
                file=sys.stderr,
            )


class _LoginJob:
    """One collective's login for the parallel runner. label() names it without any field of the row.

    The runner prints a job's label (DEBUG timing, "Stopping: waiting for ...");
    the row itself holds the API password, so it is never the job object.
    """

    def __init__(self, col: Dict[str, Any]) -> None:
        self.col = col
        self.idx = int(col["index"])

    def label(self) -> str:
        """[index] host, as the login lines show it."""
        return f"[{self.idx}] {self.col.get('fqdn') or self.col.get('agip') or ''}"


def login_collectives(collectives: list, *, step: str = "[1/N]") -> ClientMap:
    """POST /admin/login per collective, up to API_LOGIN_CONCURRENCY at a time. Fail-soft; halt if none succeed.

    Logins used to run one after another, so a Controller that did not answer
    held up every other one for its full timeout. They now run in parallel
    through the shared runner, each collective's lines printed together.
    """
    from core.batch import run_target_batch

    step_banner(step, "Log in to each Controller API", f"{len(collectives)} Controller{'s' if len(collectives) != 1 else ''}")
    clients: ClientMap = {}
    ca_only: List[int] = []  # collectives that stopped only on a CA file (E06)
    lock = threading.Lock()

    def _login_one(job: _LoginJob) -> None:
        """One collective: log in, or print why not (E06 / E02). Never raises, so the others go on."""
        col, idx = job.col, job.idx
        user = col.get("api_username") or col.get("admin_username") or ""
        password = col.get("api_password") or col.get("admin_password") or ""
        host = col.get("fqdn") or col.get("agip") or ""
        debug_log(f"login: idx={idx} host={host!r} user={user!r}")
        if not user or not password:
            print_error(
                "E02",
                f"[{idx}] LOGIN FAILED: missing api_username/api_password",
                "Set api_username and api_password (global or per collective).",
            )
            return
        print(f"      [{idx}] {host} as {user}...")
        client = AppGateClient(col.get("fqdn") or "", fallback_ip=col.get("agip") or "")
        try:
            client.login(user, password)
            with lock:
                clients[idx] = client
            print(f"      [{idx}] {color_ok('Authenticated')}")
        except Exception as exc:
            from core.ca_pin import CaPinError

            if isinstance(exc, CaPinError):
                # A CA problem is E06 only: nothing was contacted, so it is not a
                # login failure (E02) and not "could not reach".
                with lock:
                    ca_only.append(idx)
                print_error("E06", f"[{idx}] {exc}", *_ca_hints(permission=getattr(exc, "permission", False)))
                return
            from core.vendor import is_local_load_error, load_failure_hint

            if getattr(exc, "code", "") in ("E06", "E18") and getattr(exc, "hint", None) is not None:
                # A certificate problem (ControllerTlsError): its own code and next
                # step, not "LOGIN FAILED" with a password hint.
                print_error(exc.code, f"[{idx}] {exc}", exc.hint)
                return
            if is_local_load_error(exc):
                # A file on this computer could not be read or loaded (for
                # example fapolicyd refused part of a package): nothing reached
                # the Controller, so it is not a login failure (E02).
                print_error("E15", f"[{idx}] Could not load a local file before login: {exc}",
                            load_failure_hint(exc) + " Nothing was sent to the Controller.")
                return
            text = str(exc)
            # Hints follow the cause: a Controller that never answered got the
            # password hints, and a wrong password got the network ones.
            if "not a CA" in text or "Could not verify permissions" in text:
                # Not a CaPinError here (no flag): an unreadable ACL is the only
                # permission case this text test still has to catch.
                hints = _ca_hints(permission="Could not verify permissions" in text)
            elif text.startswith("Could not reach"):
                hints = (
                    f"From this computer: DNS for the FQDN, routing, and any firewall to port {APPGATE_ADMIN_PORT}. "
                    "No password was sent to an address that did not answer.",
                )
            elif "HTTP 403" in text:
                from api.appgate import LOGIN_FORBIDDEN_HINT

                hints = (LOGIN_FORBIDDEN_HINT,)
            elif "HTTP 401" in text:
                hints = ("Fix api_username / api_password for this collective in menu C, then run again.",)
            else:
                hints = (
                    "Check api_username/api_password and MFA exemption.",
                    f"Port {APPGATE_ADMIN_PORT} /admin. A bad CA file is E06, not a password error.",
                )
            print_error("E02", f"[{idx}] LOGIN FAILED: {exc}", *hints)

    def _unexpected(job: _LoginJob, exc: BaseException) -> None:
        """A bug inside one login must not stop the others; say which collective, never its row."""
        print_error("E02", f"{job.label()} LOGIN FAILED: {type(exc).__name__}: {exc}")

    jobs = [_LoginJob(col) for col in collectives]
    # print(f"DEBUG login: {len(jobs)} collective(s), up to {API_LOGIN_CONCURRENCY} at a time")
    run_target_batch(jobs, _login_one, API_LOGIN_CONCURRENCY, _unexpected)
    if not clients:
        if ca_only and len(ca_only) == len(collectives):
            # print("DEBUG login: every collective stopped on its CA file")
            halt("E06", "No Controller could be used: none has a usable CA file (missing, not a CA, "
                        "or open to other users; see above)")
        halt(
            "E02",
            "No Controller accepted login",
            "Each Controller's reason and next step are shown above.",
        )
    return clients


def _ca_hints(*, permission: bool) -> tuple:
    """Next steps for an E06 line, chosen by its cause.

    A CA file or certs/ folder that other users can change is a permissions
    problem (CaPinError.permission): the fix is to restrict it, and turning
    certificate checks off (INSECURE_API) is the wrong advice there, so it is
    not offered. For a missing file or one that is not a CA, the usual
    copy-the-file hint stays, with INSECURE_API named as the lab-only way round.
    """
    if permission:
        return (
            "Restrict the file or folder named above to your account: only you, SYSTEM and Administrators "
            "may change it (Windows: icacls <path> /remove:g *S-1-5-32-545 for BUILTIN\\Users, and the same "
            "for any other group listed). No password was sent.",
        )
    return ("Put the root CA of the certificate the Controller presents on its admin port at the path in the E06 "
            "line: the Appgate SDP CA with AppGate's default admin certificate, otherwise your PKI's root (check with "
            "openssl s_client -connect <controller>:8443 -showcerts). No password was sent.",
            "INSECURE_API=True skips the file. LAB_MODE does not.")


def select_appliances(
    clients: ClientMap,
    *,
    step: str = "[2/N]",
    inventory_out: Optional[List[Target]] = None,
    skip_status: Optional[tuple] = None,
) -> List[Target]:
    """GET /appliances + status, exclude prompt. Halt if none left.

    inventory_out, when given, receives every appliance of the selected
    collectives that has an address: the selectable ones (including those the
    operator excluded) and the ones skipped for their health, so a caller can
    tell a whole collective from part of one. Skipped boxes are listed after
    the table and can be included after a confirm.
    skip_status: health values to set aside (None = APPLIANCE_SKIP_STATUS);
    only read-only tools pass a shorter list.
    """
    step_banner(step, "Read appliances from every Controller")
    inventory: List[Target] = []
    skipped: List[Target] = []
    # Passed only when set, so a caller that never asks keeps the default list.
    extra = {} if skip_status is None else {"skip_status": skip_status}
    # print(f"DEBUG inventory: skip_status={skip_status!r}")
    for idx, client in sorted(clients.items()):
        try:
            inventory.extend(
                client.list_targets(
                    collective=idx,
                    fallback_ip=client.fallback_ip,
                    collective_fqdn=client.fqdn,
                    skipped_out=skipped,
                    **extra,
                )
            )
        except Exception as exc:
            print(f"      [{idx}] list failed: {exc}", file=sys.stderr)
    if not inventory and not skipped:
        halt(
            "E03",
            "No selectable appliances",
            "Activated boxes with hostname/IP; Appliance View.",
        )
    # Labels must be unique before the table, exclude and backups use them.
    mark_label_collisions(inventory + skipped)
    print(f"      Found {len(inventory)} selectable appliance(s)"
          + (f", {len(skipped)} skipped for health" if skipped else ""))
    debug_log(f"inventory: n={len(inventory)} skipped={len(skipped)} collectives={list(clients)}")
    if inventory_out is not None:
        inventory_out.extend(inventory)
        inventory_out.extend(skipped)
    if inventory:
        pick: Dict[str, str] = {}
        selected = prompt_exclusions(
            inventory,
            after_table=(lambda: _print_skipped(skipped)) if skipped else None,
            skipped_count=len(skipped),
            skipped_pick=pick,
        )
        selected += _offer_skipped(skipped, listed=True, preset=pick.get("raw", ""))
    else:
        selected = _offer_skipped(skipped)
    if not selected:
        if skipped:
            # Every box left was one set aside for health and none was included,
            # so "Enter keeps all" would be wrong here: Enter includes none.
            halt(
                "E04",
                "Nothing left after exclusions",
                f"Include skipped boxes with +S1-S{len(skipped)} (or some of them), "
                "or check their health in the Admin UI.",
            )
        halt("E04", "Nothing left after exclusions", "Press Enter to keep all.")
    print(f"      Selected {len(selected)} appliance(s)")
    return selected


def _print_skipped(skipped: List[Target]) -> None:
    """The boxes set aside for their health, numbered S1, S2, ... (printed under the appliance table)."""
    from core.color import health as color_health

    print("\n      Skipped for health (not in this run unless you include them):")
    for n, t in enumerate(skipped, 1):
        host = t.ssh_fqdn or t.ssh_ip or "-"
        note = _recent_change_note(t)
        print(f"      S{n:<3} {t.label():<32} {host:<26} {color_health(t.health, stream=sys.stdout)}{note}")


def _recent_change_note(target: Target) -> str:
    """'  (changed 3 min ago; often a short sync)' for a warning/busy box the Controller changed within HEALTH_RECENT_CHANGE_MIN, else ''.

    Every change makes an appliance show warning or busy for a short while,
    so a box set aside right after a menu run is usually fine. The note only
    helps the operator decide whether to include it; the box stays set aside.
    """
    from datetime import datetime, timezone

    from config import HEALTH_RECENT_CHANGE_MIN

    if str(target.health or "").lower() not in ("warning", "busy") or not target.updated:
        return ""
    try:
        when = datetime.fromisoformat(target.updated.replace("Z", "+00:00"))
    except ValueError:
        return ""
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    minutes = (datetime.now(timezone.utc) - when).total_seconds() / 60
    # print(f"DEBUG skipped: {target.label()} changed {minutes:.1f} min ago")
    if not 0 <= minutes <= HEALTH_RECENT_CHANGE_MIN:
        return ""
    return f"  (changed {max(1, round(minutes))} min ago; often a short sync)"


# More boxes than this in an include confirm are summed up by health instead of named one by one.
SKIPPED_CONFIRM_NAME_MAX = 10
# S1, s1-s32, s1-32: one skipped box or a range of them (an S on the right side is optional).
_S_TOKEN = re.compile(r"s(\d+)(?:\s*-\s*s?(\d+))?", re.IGNORECASE)


def _skipped_row_keys(skipped: List[Target]) -> List[set]:
    """Names the include prompt accepts for skipped box n: n and Sn, plus every name the appliance table accepts.

    The names come from inventory.appliance_name_keys, the same helper the
    appliance prompt uses, so a box answers to the same hostname, N.hostname,
    label, FQDN, IP or id at both prompts.
    """
    from core.inventory import appliance_name_keys

    return [{str(n), f"s{n}"} | names for n, names in enumerate(appliance_name_keys(skipped), 1)]


def _skipped_answer_parts(raw: str) -> List[Tuple[str, str]]:
    """Each comma part of an include answer as (what was typed, rewritten for select_rows).

    S1-S32 becomes 1-32 so expand_exclude_tokens can expand it, and no sign on
    the first part means + (the old answer S1,S3 still means include). The
    typed text is kept so an error names what the operator entered, not "+9"
    for S9.
    """
    pairs: List[Tuple[str, str]] = []
    for part in raw.split(","):
        typed = part.strip()
        if not typed:
            continue
        sign, body = "", typed
        if body[0] in "+-":
            sign, body = body[0], body[1:].strip()
        m = _S_TOKEN.fullmatch(body)
        if m:
            body = m.group(1) + (f"-{m.group(2)}" if m.group(2) else "")
        pairs.append((typed, sign + body))
    if pairs and pairs[0][1][:1] not in ("+", "-"):
        pairs[0] = (pairs[0][0], "+" + pairs[0][1])
    return pairs


def _skipped_answer(raw: str) -> str:
    """The include answer rewritten for select_rows (see _skipped_answer_parts)."""
    return ",".join(rewritten for _typed, rewritten in _skipped_answer_parts(raw))


def _offer_skipped(skipped: List[Target], *, listed: bool = False, preset: str = "") -> List[Target]:
    """Let the operator include boxes set aside for their health, after a confirm. listed: already printed under the table.

    They used to vanish behind one "skip ..." line, so a Controller at
    "warning" could never be configured and nobody noticed why. Default is
    none: a box in that state may not respond, so including it is a choice.
    The answer works like the other add / remove prompts (select_rows):
    +S1-S32 includes those, -S5 includes every skipped box but S5, and a
    wrong answer is asked again. Before, only single S tokens worked and one
    typo dropped the whole answer, so 32 boxes at "warning" meant 32 tokens.
    """
    if not skipped:
        return []
    if not listed:
        _print_skipped(skipped)
    from core.checks import select_rows

    keys = _skipped_row_keys(skipped)
    # preset: S tokens already typed at the appliance prompt (only skipped boxes); the confirm below still applies.
    raw = preset.strip()
    while True:
        if not raw:
            raw = input(
                f"      Include skipped boxes? (+S1-S{len(skipped)} all, +S1,S3 some, -S2 all but S2; "
                "Enter for none; Q cancels): "
            ).strip()
        if not raw:
            return []
        if raw.lower() in ("q", "quit"):
            print("      Cancelled.")
            raise SystemExit(0)
        pairs = _skipped_answer_parts(raw)
        answer = ",".join(rewritten for _typed, rewritten in pairs)
        # print(f"DEBUG select: skipped answer {raw!r} -> {answer!r}")
        try:
            kept, unmatched, _only = select_rows(answer, keys)
        except ValueError as exc:
            print(f"      {exc}", file=sys.stderr)
            raw = ""
            continue
        if unmatched:
            # select_rows reports "<sign><part>" from the rewritten answer; show the typed text instead.
            typed_by_body = {rewritten.lstrip("+-").strip().lower(): typed for typed, rewritten in pairs}
            shown = [clean_for_terminal(typed_by_body.get(u[1:].strip().lower(), u)) for u in unmatched]
            print(f"      Not a skipped box: {', '.join(shown)}. Nothing was included; enter the list again.",
                  file=sys.stderr)
            raw = ""
            continue
        break
    picked = [skipped[i] for i in kept]
    if not picked:
        print("      None included.")
        return []
    if len(picked) <= SKIPPED_CONFIRM_NAME_MAX:
        names = ", ".join(f"{t.label()} ({t.health})" for t in picked)
    else:
        # A list of 32 names pushes the question off the screen; the S list above already names them.
        counts: Dict[str, int] = {}
        for t in picked:
            counts[str(t.health or "unknown")] = counts.get(str(t.health or "unknown"), 0) + 1
        names = f"{len(picked)} skipped boxes (" + ", ".join(f"{n} {h}" for h, n in sorted(counts.items())) + ")"
    if not prompt_yes(f"      Include {names}? It may not respond or may fail part way. [y/N]: "):
        print("      None included.")
        return []
    for t in picked:
        # Included on purpose from here on: it runs like any selected box.
        t.skip_reason = ""
    # print(f"DEBUG select: included skipped {[t.label() for t in picked]}")
    return picked


def preview_then_apply(
    selected: List[Target],
    *,
    preview: Callable[[], None],
    apply: Callable[[List[Target]], None],
    report: Callable[[bool, str], None],
    prompt: str,
    confirm: Optional[Callable[[List[Target]], bool]] = None,
    before_apply: Optional[Callable[[], None]] = None,
    summary: bool = True,
    dry_run_note: bool = True,
    preview_word: str = "would change",
) -> bool:
    """The run flow every changing menu shares: preview, confirm, then the live run.

    1. preview(), the preview counts, report(dry_run=True, started_at).
    2. Stop if DRY_RUN is set or nothing would change.
    3. Ask: prompt with {boxes} filled in ("3 boxes"), [y/N], or the tool's own
       confirm(boxes) when it needs more (menu 6 lockout and replace checks).
    4. before_apply(), then every preview box becomes pending, and apply(confirmed)
       runs with exactly those boxes: a tool never decides on its own which
       boxes the live run touches (that is how one menu once wrote boxes the
       confirm had not counted).
    5. The closing counts, and report(dry_run=False, started_at) in a finally,
       so a Ctrl+C mid-run still writes the report.
    Five tools used to repeat this, and the copies drifted (one had no preview
    counts). Returns True when the live run started. summary=False is for a
    tool that prints its own counts (menu 1's table does).
    """
    import config as _config
    from datetime import datetime, timezone

    from core.ui import boxes, run_summary

    started_at = datetime.now(timezone.utc).isoformat()
    preview()
    if summary:
        run_summary(selected, preview=True, preview_word=preview_word)
    report(True, started_at)
    if getattr(_config, "DRY_RUN", False):
        if dry_run_note:
            print("      DRY_RUN is set — preview only.", file=sys.stderr)
        return False
    waiting = [t for t in selected if t.status == STATUS_PREVIEW]
    if not waiting:
        return False
    if confirm is not None:
        go = confirm(waiting)
    else:
        go = prompt_yes(f"\n      {prompt.format(boxes=boxes(len(waiting)))} [y/N]: ")
    # print(f"DEBUG flow: confirm={go} n={len(waiting)}")
    if not go:
        return False
    if before_apply is not None:
        before_apply()
    confirmed = []
    for target in selected:
        if target.status == STATUS_PREVIEW:
            target.status = STATUS_PENDING
            target.error = ""
            # No code from an earlier step may ride along: a pending box's code
            # is now written to the report (a not-reached box's stop code).
            target.code = ""
            confirmed.append(target)
    live_started = datetime.now(timezone.utc).isoformat()
    try:
        apply(confirmed)
        if summary:
            run_summary(selected, preview=False)
    except (OperatorStop, KeyboardInterrupt, EOFError):
        # A confirmed Ctrl+C, or closed input at a question after the confirm
        # (such as "Continue with these stored keys?"): the started boxes
        # finished, so the counts are real. Without this the console never said
        # what completed. A box that never started stays "not reached" (the
        # batch rule: nothing changed on it), but now carries E26 and a reason,
        # so the report no longer shows a bare "pending".
        _note_operator_stop(confirmed)
        if summary:
            run_summary(selected, preview=False)
        raise
    except HaltError as exc:
        # The run stopped after the confirm but before some boxes started (for
        # example E28 at the host-key store, or E23 at the backup folder). Those
        # boxes used to stay "pending" with no code, so the report and the
        # counts did not say they were never run, or why.
        _mark_not_reached(confirmed, getattr(exc, "code", ""))
        if summary:
            run_summary(selected, preview=False)
        raise
    finally:
        report(False, live_started)
    return True


def _mark_not_reached(confirmed: List[Target], code: str) -> None:
    """Fail every confirmed box still pending: the run stopped before it started, with the code already printed."""
    for target in confirmed:
        if target.status == STATUS_PENDING:
            target.status = STATUS_FAILED
            target.code = code
            target.error = "Not run: the run stopped before this box started (see the ERROR above). Nothing was changed on it."
            # print(f"DEBUG run: {target.label()} not reached, code={code!r}")


def _note_operator_stop(confirmed: List[Target]) -> None:
    """Give every confirmed box still pending after an operator stop the stop code and a reason; its status stays "not reached"."""
    from core.batch import STOPPED_CODE

    for target in confirmed:
        if target.status == STATUS_PENDING and not target.code:
            target.code = STOPPED_CODE
            target.error = "Not run: stopped by the operator before this box started. Nothing was changed on it."
            # print(f"DEBUG run: {target.label()} not reached after an operator stop")


def prompt_add_or_replace(
    current_line: str,
    *,
    add_line: str,
    replace_line: str,
    extra: str = "",
) -> bool:
    """True = replace. Q cancels (SystemExit 0)."""
    if current_line:
        print(f"      {current_line}")
    print(f"  1) {add_line}")
    print(f"  2) {replace_line}")
    if extra:
        print(f"      {extra}")
    choice = prompt_choice("Select 1, 2, or Q: ", ("1", "2", "q"))
    if choice == "q":
        print("      Cancelled.")
        raise SystemExit(0)
    return choice == "2"


def print_result(target: Target, extra: str = "", *, ok: bool = True, word: str = "") -> None:
    """One aligned result line per box per step: status word, label, host, then the detail.

    The word is OK or Failed (from ok), or Plan / Skip when word is given. A
    Failed line starts its detail with the box's error code, so it can be looked
    up in the README table without DEBUG. Color only on a terminal.
    """
    # Pad before color so ANSI codes do not shift the host column.
    # word: "Plan" for a preview line, "Skip" for a box left out on purpose. Every
    # per-box line uses this one layout, so a step reads as one aligned table.
    if word:
        from core.color import step as color_step, warn as color_warn

        label = f"{word:<6}"
        status = color_warn(label) if word == "Skip" else color_step(label)
    else:
        label = "OK    " if ok else "Failed"
        status = color_ok(label) if ok else color_fail(label)
    # The host column comes from the Controller (admin hostname or address), so
    # it is cleaned like the detail below; list_targets already drops an admin
    # hostname that is not a valid FQDN.
    host = clean_for_terminal(target.ssh_fqdn or target.ssh_ip or "")
    if not ok and not word and target.code and not (extra or "").startswith(target.code):
        # The code first, so the line can be looked up in the error table.
        extra = f"{target.code} {extra}".rstrip()
    # Cleaned once here for every menu: the detail can hold text from a box or
    # a Controller (a script's output, an error body), and an escape sequence in
    # it would otherwise reach the console.
    extra = clean_for_terminal(extra or "")
    tail = f"  {extra}" if extra else ""
    print(f"      {status}  {target.label():<32} {host:<22}{tail}".rstrip())
