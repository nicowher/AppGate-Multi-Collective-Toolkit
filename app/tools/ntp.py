"""NTP tool (menu 5).

  1/4  API login
  2/4  inventory / exclude
  3/4  find each box's SSH address (no password), then PUT appliance.ntp.servers
       (GUI/cz-configd; survives reboot). A box with no SSH address is not changed.
  4/4  per box, in parallel: SSH restart cz-customization.service (no REST for that),
       wait, chronyc ntpdata, then remove the key from the appliance document

SHA256, SHA384 and SHA512 keys get HEX: if missing. Reports never store the NTP key.
"""
import os
import re
import sys
import time

_APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from config import (
    DEBUG,
    NTP_CUSTOMIZATION_UNIT,
    SSH_CONCURRENCY,
    SSH_LOG_PREVIEW,
    NTP_KEY_LINE_ATTEMPTS,
    NTP_PULL_WAIT,
    NTP_VERSION_MIN_PEER,
    NTP_KEY_LINE_VERSION,
    NTP_VERIFY_DELAY,
    NTP_NO_SOURCE_TRIES,
    NTP_VERIFY_INTERVAL,
    NTP_VERIFY_TIMEOUT,
    WRITE_RUN_REPORT,
    warn_insecure_transport,
)
from core.color import caution
from core.inventory import STATUS_FAILED, STATUS_OK, STATUS_PENDING, STATUS_PREVIEW, STATUS_UNCHANGED, Target
from core.ui import boxes, step_banner
from core.prompts import (
    require_collectives,
    CREDENTIALS_PATH,
    _parse_collectives,
    collective_for_target,
    ensure_ntp_servers,
    prepare_collectives,
)
from core.utils import (
    cnsa_strict,
    confirm_typed_yes,
    run_tool,
    halt,
    load_credentials,
    peer_major,
    prompt_yes,
)
from core.checks import is_ip
from core.reports import begin_replaced_run, write_json_report
from core.ntp_model import canonical_ntp_key_type
from core.run import (
    preview_then_apply,
    ClientMap,
    login_collectives,
    fail_box,
    report_target_fields,
    rollback_prior,
    print_result,
    prompt_add_or_replace,
    ssh_failure_code,
    ssh_failure_reason,
    select_appliances,
)
from ssh.client import run_ssh_batch, ssh_password_for
from ssh.prime import prime_target_host_keys
from ssh.ntp import NtpSsh


def _fail(target: Target, message: str, code: str = "E11") -> None:
    """Fail-soft NTP box. Human line; the report keeps the detail, DEBUG prints the code."""
    low = message.lower()
    human = ssh_failure_reason(message)
    if human:
        pass
    elif "http " in low or "422" in message:
        human = "The Controller rejected the NTP change. The report has the reason."
    elif "replies were rejected" in low:
        # The server answers; chrony drops the replies. Point at the key, not the network.
        human = "NTP is set and the server answers, but chrony rejects its replies. Check the NTP key and keyNo on both ends."
    elif "no reply" in low and "chrony" in low:
        # chrony lists the server but it never answered: point at the network path, not the setting.
        human = "NTP is set and chrony has the server, but it got no reply. Check UDP 123 from this box to the NTP server."
    elif "chronyc" in low:
        human = "NTP is set, but this box is not in sync with the server yet. Wait and retry, or check chrony on the appliance."
    else:
        human = message
    fail_box(target, human, message, ssh_failure_code(message) or code)


def _prompt_merge_mode(clients: ClientMap, selected: List[Target]) -> bool:
    """True = replace entire ntp list. False = add/update by hostname."""
    sample = selected[0]
    client = clients.get(int(sample.collective))
    current: List[dict] = []
    if client is not None:
        try:
            current = client.peek_ntp_state(sample.appliance_id)
        except Exception as exc:
            print(f"      Could not read current NTP: {exc}", file=sys.stderr)
    # Key type and number shown per server (never the key, which the GET does
    # not return), so the operator sees what is keyed before choosing a mode.
    shown = [r["hostname"] + (f" ({_key_label(r['keyType'], r['keyNo'])})" if _row_keyed(r) else "") for r in current]
    return prompt_add_or_replace(
        f"Current NTP on {sample.label()}: "
        + (", ".join(shown) if shown else "(none / not in GET)"),
        add_line="Add (update key if hostname matches, else append)",
        replace_line="Overwrite (replace the whole NTP list with credentials.json)",
    )


def _host_list(servers: list) -> str:
    """Hostnames only for messages. Keys are never printed."""
    return ", ".join(s.get("hostname") or "?" for s in servers) or "(none)"


def _strata(text: str) -> list:
    """Every "Stratum : n" value in chronyc ntpdata output, as whole lines only.

    One parser for the verify, its failure text and the DEBUG trace, so a
    change to chrony's format is fixed in one place and the three cannot
    disagree about the same output.
    """
    return [int(m.group(1)) for m in re.finditer(r"(?im)^\s*stratum\s*:\s*(\d{1,3})\s*$", text or "")]


def _ntp_counters(text: str) -> dict:
    """chronyc ntpdata packet counters: tx, rx, valid_rx (summed over servers), and authenticated ("yes"/"no"/"").

    RX 0 means nothing came back (network path). RX above 0 with valid RX 0
    means replies arrive but chrony rejects them, usually a key or keyNo
    mismatch. Whole-line matches, like the other chronyc fields.
    """
    out = {"tx": 0, "rx": 0, "valid_rx": 0, "authenticated": "", "seen": False}
    for key, label in (("tx", "total tx"), ("rx", "total rx"), ("valid_rx", "total valid rx")):
        for m in re.finditer(rf"(?im)^\s*{label}\s*:\s*(\d+)\s*$", text or ""):
            out[key] += int(m.group(1))
            out["seen"] = True
    m = re.search(r"(?im)^\s*authenticated\s*:\s*(\w+)\s*$", text or "")
    if m:
        out["authenticated"] = m.group(1).lower()
    return out


def _keyed_servers(servers: list) -> List[dict]:
    """Servers that carry a key (key, keyType and keyNo all set): the ones the customization must add a keyed line for."""
    return [s for s in servers or [] if isinstance(s, dict) and s.get("key") and s.get("keyType") and s.get("keyNo")]


def _has_key_line(conf_lines: str, host: str, key_no: str) -> bool:
    """True when chrony's config has "server <host> ... key <keyNo> ... version <NTP_KEY_LINE_VERSION>".

    That line is what the appliance customization appends when the key is on
    the box. Without it chrony may still reach the server unauthenticated, so
    a sync check alone passed while the key was not in use.
    """
    return _key_line_state(conf_lines, host, key_no) == "ok"


def _key_line_state(conf_lines: str, host: str, key_no: str) -> str:
    """"ok" (keyed line with the expected version), "no-version" (keyed line, other or no version), or "missing".

    A box can carry the keyed line without "version 4" and still sync
    authenticated. Before, that box counted as missing: the step pulled and
    restarted NTP_KEY_LINE_ATTEMPTS times and then failed with "the
    customization did not add the keyed line", which was not true. Now only a
    missing line is re-pulled; a line without the version goes on to the
    authenticated-sync check, and the version is named only if that fails.
    """
    found = "missing"
    host_l = (host or "").strip().lower()
    for line in (conf_lines or "").splitlines():
        words = line.split()
        if len(words) < 2 or words[0].lower() not in ("server", "pool") or words[1].lower() != host_l:
            continue
        pairs = {words[i].lower(): words[i + 1] for i in range(2, len(words) - 1)}
        if pairs.get("key") != str(key_no).strip():
            continue
        if NTP_KEY_LINE_VERSION and pairs.get("version") != NTP_KEY_LINE_VERSION:
            found = "no-version"
            continue
        return "ok"
    return found


# Add mode: the servers already on each box that the PUT kept (not in
# credentials.json), keyed by collective and appliance id. Filled by step 3,
# read by step 4. Cleared at the start of each live step 3.
_KEPT_SERVERS: Dict[Tuple[int, str], List[dict]] = {}

# Boxes whose step 4 check passed in this live run, keyed like _KEPT_SERVERS.
# A stop uses it to tell a verified box from one the push left OK but never
# checked. Cleared at the start of each live run (_apply).
_VERIFIED: set = set()
# Preview result: hostnames that would lose their NTP key, per box (keyed like
# _KEPT_SERVERS). The confirm asks for a typed YES when any box is listed.
# Cleared at the start of each preview.
_KEY_DROPS: Dict[Tuple[int, str], List[str]] = {}
# Kept free of the words _fail maps to chrony or HTTP wording, so it prints as written.
UNVERIFIED_TEXT = "not verified: the run was stopped before the NTP check on this box; run menu 5 again"


def _kept_servers(merged: list, servers: list) -> List[dict]:
    """The rows of the PUT list that did not come from credentials.json (Add keeps them as they were)."""
    mine = {str((s or {}).get("hostname") or "").strip().lower() for s in servers or [] if isinstance(s, dict)}
    out = []
    for row in merged or []:
        if not isinstance(row, dict):
            continue
        host = str(row.get("hostname") or "").strip()
        if host and host.lower() not in mine:
            out.append({k: row.get(k) for k in ("hostname", "keyType", "keyNo")})
    return out


def _kept_not_answering(session, target: Target, kept: List[dict], deadline: float, interval: int) -> List[str]:
    """Hostnames of kept servers still not in sync (or, with a key, not authenticated) at deadline.

    Add only verified the new servers, so an Add that broke a server it kept
    still passed. Each kept server is checked on its own (its counters must
    not be summed with the others) and re-checked until the same deadline as
    the main verify: right after the restart a healthy server can still show
    Reach 0 for a few seconds. Same rule as the main verify (_check_servers);
    a failed check counts every pending kept server as not answering that
    try. The result is a warning, never a failure.
    """
    pending = list(kept)
    while True:
        try:
            # Kept rows come from the Controller's GET, which never returns a key,
            # so keyType and keyNo alone mark a keyed server here.
            still, _outputs = _check_servers(session, target, pending, keyed=_kept_keyed)
        except Exception:  # noqa: BLE001 - a kept server's check must not fail the box
            still = list(pending)
        pending = still
        # print(f"DEBUG ntp kept {target.label()}: not answering={[r.get('hostname') for r in pending]}")
        if not pending or time.monotonic() + interval > deadline:
            return [str(r.get("hostname")) for r in pending]
        time.sleep(interval)


def _ntpdata_not_answered(output: str, servers: list) -> bool:
    """True when chrony lists a configured server but has not heard from it yet.

    chronyc ntpdata shows such a server with "Stratum : 0" (and Reach 0 in the
    sources list). That is "configured, no reply yet", not "missing": the
    operator should check reachability from the box to the NTP server, not the
    Controller setting. Used only for the failure text after the verify times out.
    """
    text = output or ""
    low = text.lower()
    names = [str((s or {}).get("hostname") or "").strip().lower() for s in servers or [] if isinstance(s, dict)]
    names = [n for n in names if n]
    if not names or not any(n in low for n in names):
        return False
    strata = _strata(text)
    return bool(strata) and all(v == 0 for v in strata)


def _ntpdata_debug(label: str, output: str, servers: list) -> None:
    """DEBUG only: show what the NTP verify sees, field by field, so an FQDN server that never verifies can be explained.

    Prints the chronyc lines that carry the server address, leap status,
    stratum and reference ID, then each configured hostname with whether it
    appears in the output and the result of each check. chronyc output holds no
    keys or passwords; NTP keys are never part of it.
    """
    text = output or ""
    fields = [
        ln.strip() for ln in text.splitlines()
        if re.match(r"(?i)^\s*(remote address|reference id|leap status|stratum|authenticated|total (valid )?rx|total tx)\s*:", ln)
    ]
    print(f"      DEBUG ntpdata {label}: {len(text.splitlines())} line(s) of chronyc output", file=sys.stderr)
    for ln in fields[:24]:
        print(f"      DEBUG ntpdata {label}:   {ln[:120]}", file=sys.stderr)
    low = text.lower()
    leap_ok = any(
        m.group(1).lower() == "normal"
        for m in re.finditer(r"(?im)^\s*leap status\s*:\s*(.+?)\s*$", text)
    )
    strata = _strata(text)
    for s in servers:
        host = str((s or {}).get("hostname") or "").strip()
        if host:
            print(
                f"      DEBUG ntpdata {label}: server {host!r} named in output={host.lower() in low} "
                f"| is an IP={is_ip(host)} | leap normal={leap_ok} | strata={strata[:6]}",
                file=sys.stderr,
            )
    print(f"      DEBUG ntpdata {label}: verify result={_ntpdata_ok(output, servers)}", file=sys.stderr)


def _ntpdata_ok(output: str, servers: list) -> bool:
    """A hostname echo is not sync. Require a normal leap and a real stratum.

    chronyc ntpdata prints one field per line ("Leap status     : Normal",
    "Stratum         : 2"). Each is matched as a whole line, so "Not synchronised
    (normal soon)" or the word normal elsewhere in the output does not count.
    """
    text = output or ""
    low = text.lower()
    if not low.strip() or "cannot talk" in low or "not authorised" in low:
        return False
    leap_lines = [m.group(1) for m in re.finditer(r"(?im)^\s*leap status\s*:\s*(.+?)\s*$", text)]
    # print(f"DEBUG ntpdata: leap={leap_lines!r}")
    if not leap_lines or not any(v.lower() == "normal" for v in leap_lines):
        return False
    strata = _strata(text)
    stratum = strata[0] if strata else None
    if stratum is None or not 1 <= stratum <= 15:
        return False
    names = []
    for s in servers:
        host = str((s or {}).get("hostname") or "").strip()
        if host:
            names.append(host.lower())
    if names and not any(n in low for n in names):
        return False
    return True


def _server_verified(output: str, server: dict, keyed: Optional[bool] = None) -> bool:
    """One server's own chronyc output: in sync (see _ntpdata_ok), and with a key, authenticated with valid replies.

    With a key, in sync is not enough: a box without the keyed line still
    synced unauthenticated and passed. keyed: None reads it from the row
    (key, keyType and keyNo set); the kept-server check passes its own rule.
    """
    if not _ntpdata_ok(output, [server]):
        return False
    if keyed is None:
        keyed = bool(_keyed_servers([server]))
    if not keyed:
        return True
    counters = _ntp_counters(output)
    # print(f"DEBUG ntp verify: {server.get('hostname')} auth={counters['authenticated']} valid_rx={counters['valid_rx']}")
    return counters["authenticated"] == "yes" and counters["valid_rx"] > 0


def _kept_keyed(server: dict) -> bool:
    """A kept server counts as keyed when it has keyType and keyNo (the GET never returns the key itself)."""
    return bool(server.get("keyType") and server.get("keyNo"))


def _server_name(server: Any) -> str:
    """The hostname a server row is reported and looked up by (the same text ntpdata_each uses)."""
    return str((server or {}).get("hostname") or "").strip() if isinstance(server, dict) else str(server or "").strip()


def _no_such_source(output: str) -> bool:
    """True when chronyc answered "503 No such source" for this server: chrony has no source for it at all.

    Different from "not in sync yet" (a source with Reach 0): no wait fixes a
    missing source, so the verify stops asking about it.
    """
    return "no such source" in (output or "").lower()


def _check_servers(session, target: Target, servers: List[dict], keyed: Optional[Callable[[dict], bool]] = None):
    """One verify try for several servers: (servers not verified yet, {hostname: chronyc text}).

    Shared by the main verify and the kept-server check, so both apply the
    same rule. One SSH call reads the sources lists once and asks ntpdata
    about each server; each server is judged on its own text.
    """
    outputs = session.ntpdata_each(target, servers)
    still = [s for s in servers
             if not _server_verified(outputs.get(_server_name(s), ""), s, keyed(s) if keyed else None)]
    # print(f"DEBUG ntp check: {len(servers)} server(s), not verified={[_server_name(x) for x in still]}")
    return still, outputs


def _desired_rows(servers: list) -> List[dict]:
    """credentials.json servers in the peek_ntp_state shape (hostname lowercased, canonical keyType, keyNo as text)."""
    rows = []
    for s in servers:
        host = str(s.get("hostname") or "").strip().lower()
        if not host:
            continue
        key_no = s.get("keyNo")
        rows.append(
            {
                "hostname": host,
                "keyType": canonical_ntp_key_type(s.get("keyType")),
                "keyNo": "" if key_no in ("", None) else str(key_no),
                "has_key": bool(s.get("key")),
            }
        )
    return rows


def _row_keyed(row: dict) -> bool:
    """A server uses a key. The Controller's GET leaves the key out, so the key type or number is the sign."""
    return bool(row.get("keyType") or row.get("keyNo") or row.get("has_key"))


def _key_label(key_type: str, key_no: str) -> str:
    """Key slot for messages, for example "SHA256 #99". The key itself is never shown."""
    kt = canonical_ntp_key_type(key_type) or "key"
    return f"{kt} #{key_no}" if key_no else kt


def _ntp_changes(current: List[dict], servers: list, overwrite: bool) -> Tuple[List[str], List[str]]:
    """What the PUT does to one box's servers: (lines for the preview, hostnames that lose their key).

    Before, the preview said only "overwrite a, b": a server Overwrite drops,
    and a keyed server turned into one with no key, were not shown, and the old
    key cannot be read back to restore it. Add drops a key too when
    credentials.json lists a keyed host by name only (the API merge removes
    the old key fields). Mirrors update_ntp_servers: Overwrite keeps only the
    listed servers in their order; Add updates matching hosts and appends the rest.
    """
    desired = _desired_rows(servers)
    by_host = {r["hostname"]: r for r in current}
    wanted = {r["hostname"] for r in desired}
    lines: List[str] = []
    drops: List[str] = []
    if overwrite:
        for row in current:
            if row["hostname"] not in wanted:
                had = f" (had key {_key_label(row['keyType'], row['keyNo'])})" if _row_keyed(row) else ""
                lines.append(f"remove {row['hostname']}{had}")
    for row in desired:
        old = by_host.get(row["hostname"])
        new_label = _key_label(row["keyType"], row["keyNo"]) if _row_keyed(row) else "none"
        if old is None:
            lines.append(f"add {row['hostname']}" + (f" (key {new_label})" if new_label != "none" else ""))
            continue
        old_label = _key_label(old["keyType"], old["keyNo"]) if _row_keyed(old) else "none"
        if old_label != new_label:
            lines.append(f"{row['hostname']}: key {old_label} -> {new_label}")
            if new_label == "none":
                drops.append(row["hostname"])
    # A box that has a keyed server now and none after the change loses NTP
    # authentication even when no single server is unkeyed: an Overwrite that
    # drops the only keyed server did that behind a plain y/N. Those removed
    # servers count as key drops too, so the confirm asks for a typed YES.
    if overwrite:
        after = desired
    else:
        after = [r for r in current if r["hostname"] not in wanted] + desired
    if any(_row_keyed(r) for r in current) and not any(_row_keyed(r) for r in after):
        for row in current:
            if _row_keyed(row) and row["hostname"] not in drops:
                drops.append(row["hostname"])
    if overwrite:
        order = [r["hostname"] for r in desired]
        if [r["hostname"] for r in current if r["hostname"] in wanted] != [h for h in order if h in by_host] or lines:
            lines.append("order after: " + (", ".join(order) or "(none)"))
        if not lines:
            lines.append("same servers and key slots; the key values are sent again")
    # print(f"DEBUG ntp: changes={lines} key_drops={drops}")
    return lines, drops


def _already_set(current_rows: Optional[List[dict]], servers: list, overwrite: bool) -> bool:
    """True when Add would change nothing on this box (same hostnames, key type, key number, key present).

    Overwrite always counts as a change: the peek shows hostnames and key
    metadata only, so a new key value with the same metadata would be missed.
    A failed peek (None) counts as a change, so the box is previewed rather
    than skipped. keyType is compared in its canonical spelling (SHA512, as the
    Controller stores it), so "sha-512" or "SHA2" in credentials.json still matches.
    """
    if overwrite or current_rows is None:
        return False
    by_host = {r["hostname"]: r for r in current_rows}
    desired_rows = _desired_rows(servers)
    return bool(desired_rows) and all(by_host.get(r["hostname"]) == r for r in desired_rows)


def _warn_below_cnsa(collectives: list) -> None:
    """Warn once per NTP server whose keyType is SHA256 while CNSA_STRICT is on.

    Printed in the preview so the operator can move the key to SHA384 or SHA512
    in credentials.json before confirming. SHA256 is allowed by DISA, so it is a
    warning, not a refusal. Each host is named once even when several
    collectives use it.
    """
    if not cnsa_strict():
        return
    seen = set()
    for col in collectives or []:
        # Advice only: a collective or row in an unexpected shape is skipped,
        # never allowed to stop the preview.
        rows = col.get("ntp_servers") if isinstance(col, dict) else None
        if not isinstance(rows, list):
            continue
        for s in rows:
            if not isinstance(s, dict):
                continue
            host = str(s.get("hostname") or "").strip()
            if not host or host.lower() in seen:
                continue
            if canonical_ntp_key_type(s.get("keyType")) == "SHA256":
                seen.add(host.lower())
                print(f"      WARNING: NTP keyType SHA256 for {host} is below CNSA 2.0; SHA384 or SHA512 is preferred.",
                      file=sys.stderr)
    # print(f"DEBUG ntp: below-CNSA hosts={sorted(seen)}")


def _note_named_servers(collectives: list) -> None:
    """Advice once per preview when any NTP server is given by name, not address.

    Each box resolves the name itself; in the lab a name resolved to its IPv6
    address first on a box with no IPv6 route, so chrony never reached it and
    the verify failed with no clear reason. An IP address avoids that.
    """
    names = []
    for col in collectives or []:
        rows = col.get("ntp_servers") if isinstance(col, dict) else None
        for s in rows if isinstance(rows, list) else []:
            host = str(s.get("hostname") or "").strip() if isinstance(s, dict) else ""
            if host and not is_ip(host) and host not in names:
                names.append(host)
    if names:
        print(f"      Note: {', '.join(names)} given by name; each box resolves it itself and may get an IPv6 "
              "address first. A box without IPv6 routing then cannot reach it; an IP address avoids this.")


_REMOTE_ADDRESS = re.compile(r"(?im)^\s*remote address\s*:\s*(\S+)")


def _chrony_addresses(output: str) -> List[str]:
    """The addresses chrony is using for one server, from that server's ntpdata ("Remote address : ...")."""
    out: List[str] = []
    for addr in _REMOTE_ADDRESS.findall(output or ""):
        if is_ip(addr) and addr not in out:
            out.append(addr)
    return out


def _name_hint(lookup: str, name: str, chrony_addrs: Sequence[str] = ()) -> str:
    """One clause on how a server given by name was resolved, or "" when there is nothing to add.

    Judged by the address chrony actually uses (its ntpdata "Remote address"),
    not by the box's lookup order: on the lab gateway getent listed the IPv6
    address first while chrony used the IPv4 one, so a lookup-order hint
    would have blamed IPv6 for a failure it had nothing to do with. The
    lookup (getent ahosts) is used only when chrony has no address for the
    name at all.
    """
    lookup_addrs: List[str] = []
    for line in (lookup or "").splitlines():
        parts = line.split()
        if parts and parts[0] not in lookup_addrs and is_ip(parts[0]):
            lookup_addrs.append(parts[0])
    v4 = [a for a in lookup_addrs if ":" not in a]
    alt = f"give the IPv4 address ({v4[0]}) instead" if v4 else "give an IPv4 address instead"
    v6_used = [a for a in chrony_addrs if ":" in a]
    if v6_used:
        return (f"; chrony is using the IPv6 address {v6_used[0]} for {name}, which this box may not be able to "
                f"reach: {alt}, or fix IPv6 routing")
    if chrony_addrs:
        return ""  # IPv4 in use: the address family is not the problem
    if not lookup_addrs:
        return f"; {name} does not resolve on the box (check the box's DNS)"
    return f"; on the box {name} resolves to {', '.join(lookup_addrs[:3])}, but chrony has no source for it"


def _named_server_hint(session, target: Target, name: str, output: str = "") -> str:
    """_name_hint for a server given by name: chrony's address from output, the box's own lookup only when needed.

    "" for an address, when chrony uses IPv4, or when the lookup fails. The
    lookup is read only and runs on the pooled session.
    """
    if not name or is_ip(name):
        return ""
    used = _chrony_addresses(output)
    if used and not any(":" in a for a in used):
        return ""
    try:
        lookup = session.resolve_name(target, name)
    except Exception as exc:
        # Advice only: the failure line still prints without it.
        # print(f"DEBUG ntp {target.label()}: name lookup for {name} failed: {type(exc).__name__}")
        lookup = None
    if lookup is None and not used:
        return ""
    return _name_hint(lookup or "", name, used)


def _preview(selected: List[Target], clients: ClientMap, collectives: list, *, overwrite: bool) -> None:
    """Steps 3 and 4 as a preview: mark each box unchanged or preview, change nothing.

    Kept apart from the live run on purpose: one loop with dry-run branches once
    let the live run push boxes the preview had marked already set.
    """
    mode = "overwrite" if overwrite else "add/update"
    step_banner("[3/4]", f"Set NTP servers via the Controller API ({mode})", boxes(len(selected)))
    changing = []
    _KEY_DROPS.clear()
    for target in selected:
        servers = collective_for_target(target, collectives).get("ntp_servers") or []
        client = clients.get(int(target.collective))
        current: Optional[List[dict]] = None
        if client is not None:
            try:
                current = client.peek_ntp_state(target.appliance_id)
            except Exception as exc:
                # print(f"DEBUG ntp: preview peek failed for {target.label()}: {type(exc).__name__}")
                current = None
        if _already_set(current, servers, overwrite):
            target.status = STATUS_UNCHANGED
            print_result(target, "already set")
            continue
        target.status = STATUS_PREVIEW
        changing.append(target)
        print_result(target, f"{mode} {_host_list(servers)}", word="Plan")
        if current is None:
            print("              could not read this box's current NTP list; removals and key changes are not shown")
            continue
        lines, drops = _ntp_changes(current, servers, overwrite)
        for line in lines:
            print(f"              {line}")
        if drops:
            _KEY_DROPS[(int(target.collective), target.appliance_id)] = drops
    _warn_below_cnsa(collectives)
    _note_named_servers(collectives)
    if not changing:
        print("\n      No NTP changes to apply.")
        return
    step_banner("[4/4]", "Apply and verify NTP on each box over SSH", boxes(len(changing)))
    print(f"      Each Plan box above: pull its configuration from the Controller, restart {NTP_CUSTOMIZATION_UNIT}, "
          "then check chrony syncs with the server (with a key: authenticated, and on 6.7 the customization's keyed line).")


def _push_live(selected: List[Target], clients: ClientMap, collectives: list, *, overwrite: bool) -> List[Target]:
    """Step 3 live: find SSH addresses, then PUT NTP on each reachable box the preview would change.

    Returns the boxes whose PUT succeeded. Only boxes marked "pending" (the
    preview said they change) are touched; an "already set" box gets no PUT,
    restart or verify. The address check comes first because the PUT alone
    changes nothing on the box: without the step 4 restart the Controller would
    hold a config (and key) the box never applies. A PUT failure rolls back the
    earlier boxes and stops; a box with no SSH address fails alone.
    """
    mode = "overwrite" if overwrite else "add/update"
    step_banner("[3/4]", f"Set NTP servers via the Controller API ({mode})", boxes(len([t for t in selected if t.status == STATUS_PENDING])))
    if overwrite:
        begin_replaced_run()
    to_push = [t for t in selected if t.status == STATUS_PENDING]
    _KEPT_SERVERS.clear()
    # print(f"DEBUG ntp: push={[t.label() for t in to_push]} skip_unchanged={[t.label() for t in selected if t.status == STATUS_UNCHANGED]}")
    prime_target_host_keys(to_push, collectives)
    done = []
    for target in to_push:
        if target.status == STATUS_FAILED:
            # print(f"DEBUG ntp: skip PUT {target.label()!r}, no SSH address: {target.detail!r}")
            reason = target.error or "no SSH address"
            target.error = f"NTP not changed: SSH not reachable before the change ({reason})"
            print_result(target, target.error, ok=False)
            continue
        servers = collective_for_target(target, collectives).get("ntp_servers") or []
        client = clients.get(int(target.collective))
        if client is None:
            _fail(target, "no API client for this collective")
            continue
        try:
            merged = client.update_ntp_servers(
                target.appliance_id,
                servers,
                overwrite=overwrite,
                snapshot_label=target.label(),
            )
        except Exception as exc:
            # A guard or Controller refusal (AppliancePutError) and any other error stop the same way.
            # print(f"DEBUG ntp: E11 put {target.label()!r} {type(exc).__name__}")
            _fail(target, str(exc), code="E11")
            rollback_prior(done)
            break
        target.status = STATUS_OK
        done.append((target, client))
        if not overwrite:
            _KEPT_SERVERS[(int(target.collective), target.appliance_id)] = _kept_servers(merged, servers)
        print_result(target, f"NTP servers set ({len(merged)}, {mode})")
        if DEBUG:
            print(f"      DEBUG ntp hosts={[s.get('hostname') for s in merged if isinstance(s, dict)]}", file=sys.stderr)
    return [t for t in to_push if t.status == STATUS_OK]


def _restart_and_verify(live: List[Target], clients: ClientMap, collectives: list) -> None:
    """Step 4 live: per box, restart the NTP apply service, wait, verify chrony, then strip the key.

    Each box is one job in the shared SSH batch (SSH_CONCURRENCY at a time),
    like the other menus: before, boxes went one at a time in two loops, so
    the step grew with every box, and it missed the batch's grouped output,
    wrong-password retry and Ctrl+C handling (boxes already started are named
    and finish). The restart reuses the address pinned before step 3. A restart
    failure keeps the PUT (it is not rolled back) and says so, so the operator
    reruns menu 5.
    """
    step_banner(
        "[4/4]",
        "Apply and verify NTP on each box over SSH",
        f"{boxes(len(live))}, up to {SSH_CONCURRENCY} at a time",
    )
    if not live:
        return

    def _one(target: Target) -> None:
        """One box: restart, wait NTP_VERIFY_DELAY, re-check chronyc until NTP_VERIFY_TIMEOUT, then remove the key from the API copy.

        chrony may not poll a new server within the first wait (Reach 0,
        Stratum 0), so a single check made pass or fail a race. Each re-check
        reuses this box's pooled SSH session: no new login, so no SSHBRUTE count.
        """
        col = collective_for_target(target, collectives)
        servers = col.get("ntp_servers") or []
        keyed = _keyed_servers(servers)
        session = NtpSsh(col["ssh_username"], ssh_password_for(target, col))
        # The customization's keyed line exists on 6.7 (v24) only. On 7.0 (v25)
        # the version is set in the PUT, so there is no line to wait for; the
        # authenticated-sync check below is the test there.
        peer = peer_major(getattr(clients.get(int(target.collective)), "api_version", ""))
        line_check = bool(keyed) and peer < NTP_VERSION_MIN_PEER
        attempts = max(1, int(NTP_KEY_LINE_ATTEMPTS)) if line_check else 1
        missing: List[dict] = []
        # Keyed servers whose line has no "version <NTP_KEY_LINE_VERSION>": not
        # re-pulled; named in the failure only if chrony is not authenticated.
        versionless: List[str] = []
        for attempt in range(1, attempts + 1):
            try:
                # Pull first: the customization only adds the keyed line when the
                # key is already on the box when it runs.
                pulled = session.pull_configuration(target)
                if DEBUG:
                    print(f"      DEBUG {target.label()}: cz-config pull-configuration: {(pulled or '').strip()[:80]!r}",
                          file=sys.stderr)
                if line_check:
                    # The pull returns before the box has applied it; without a
                    # short wait the first restart missed the key on 6.7.
                    time.sleep(max(0, int(NTP_PULL_WAIT)))
                session.restart_customization(target)
            except Exception as exc:
                if "(auth)" in str(exc).lower():
                    # Let the batch offer the password retry; the PUT stays either way.
                    raise
                _fail(target, f"customization restart: {exc}", code="E17")
                target.error += " The NTP change is saved on the Controller but not applied; run menu 5 again on this box."
                print(f"      {target.label()}: NTP change kept on the Controller, not applied on the box.", file=sys.stderr)
                return
            if DEBUG:
                print(f"      DEBUG {target.label()}: restarted {NTP_CUSTOMIZATION_UNIT} (attempt {attempt})", file=sys.stderr)
            if not line_check:
                break
            lines = session.chrony_server_lines(target)
            states = {id(s): _key_line_state(lines, s.get("hostname"), s.get("keyNo")) for s in keyed}
            missing = [s for s in keyed if states[id(s)] == "missing"]
            versionless = [_server_name(s) for s in keyed if states[id(s)] == "no-version"]
            if DEBUG:
                print(f"      DEBUG {target.label()}: chrony server lines: {(lines or '').strip()[:SSH_LOG_PREVIEW]!r}",
                      file=sys.stderr)
            if not missing:
                break
            if attempt < attempts:
                # The box may not have had the key yet; pull and restart again.
                time.sleep(max(1, int(NTP_VERIFY_INTERVAL)))
        if missing:
            names = ", ".join(f"{s.get('hostname')} (key {s.get('keyNo')})" for s in missing)
            _fail(target, f"the appliance customization did not add the keyed NTP line for {names} after "
                          f"{attempts} pull and restart attempt(s), so chrony will not use the key: the customization "
                          "did not run or is not assigned to this box (check it in the Admin UI); then reboot the box "
                          "or run menu 5 again", code="E17")
            return
        try:
            burst_out = session.burst(target)
            if DEBUG:
                print(f"      DEBUG {target.label()}: chronyc burst: {(burst_out or '').strip()[:80]!r}", file=sys.stderr)
        except Exception as exc:
            # Advisory: the verify below still runs and reports the real state.
            if DEBUG:
                print(f"      DEBUG {target.label()}: chronyc burst failed: {exc}", file=sys.stderr)
        started = time.monotonic()
        deadline = started + max(int(NTP_VERIFY_TIMEOUT), int(NTP_VERIFY_DELAY))
        interval = max(1, int(NTP_VERIFY_INTERVAL))
        time.sleep(NTP_VERIFY_DELAY)
        tries = 0
        # Every configured server is checked on its own output. One combined
        # ntpdata judged only the first Stratum line and passed when any name
        # appeared, so a second server that never answered still passed (and in
        # the other order a good box failed). Servers already verified are not
        # asked again; all re-checks reuse this box's pooled session.
        pending = [s for s in servers if _server_name(s)]
        outputs: Dict[str, str] = {}
        # Tries in a row on which chrony said it has no such source, per server.
        no_source: Dict[str, int] = {}
        while True:
            tries += 1
            try:
                still, now = _check_servers(session, target, pending)
            except Exception as exc:
                raise RuntimeError(f"chronyc ntpdata: {exc}") from exc
            outputs.update(now)
            pending = still
            for server in pending:
                name = _server_name(server)
                no_source[name] = no_source.get(name, 0) + 1 if _no_such_source(outputs.get(name, "")) else 0
            # Waiting cannot help a server chrony does not have at all. Two tries
            # in a row, not one: right after the restart chrony may still be
            # resolving a name. Before, this retried until NTP_VERIFY_TIMEOUT
            # and then said "not using the new server yet. Wait and retry".
            gone = [s for s in pending if no_source.get(_server_name(s), 0) >= NTP_NO_SOURCE_TRIES]
            last = not pending or bool(gone) or time.monotonic() + interval > deadline
            if DEBUG:
                for server in (servers if (tries == 1 or last) else []):
                    out = outputs.get(_server_name(server), "")
                    print(f"      DEBUG ntpdata {target.label()} try {tries}: {out[:SSH_LOG_PREVIEW]!r}", file=sys.stderr)
                    _ntpdata_debug(target.label(), out, [server])
                if not (tries == 1 or last):
                    # One line between the first and last try: the full block repeated
                    # every few seconds buried the result.
                    names = ", ".join(str(s.get("hostname")) for s in pending)
                    print(f"      DEBUG ntpdata {target.label()} try {tries}: not in sync yet: {names}", file=sys.stderr)
            if last:
                break
            time.sleep(interval)
        waited = int(round(time.monotonic() - started))
        absent = [s for s in pending if _no_such_source(outputs.get(_server_name(s), ""))]
        if absent:
            names = ", ".join(_server_name(s) for s in absent)
            others = [_server_name(s) for s in pending if s not in absent]
            also = f" (also not verified: {', '.join(others)})" if others else ""
            # print(f"DEBUG ntp {target.label()}: no chrony source for {names} after {tries} tries")
            hint = "".join(_named_server_hint(session, target, _server_name(s), outputs.get(_server_name(s), "")) for s in absent)
            _fail(target, f"chrony on the box has no source for {names} after the pull and restart ({waited} s): "
                          "the pulled configuration did not add it. Check the appliance's NTP settings and the "
                          f"NTP customization; waiting will not help{hint}{also}", code="E17")
            return
        if pending:
            # The first server that did not verify decides the reason; all of them are named.
            server = pending[0]
            name = _server_name(server)
            others = [_server_name(s) for s in pending[1:]]
            also = f" (also not verified: {', '.join(others)})" if others else ""
            out = outputs.get(name, "")
            preview = " | ".join(ln.strip() for ln in (out or "").splitlines() if ln.strip())[:SSH_LOG_PREVIEW]
            print(f"      {target.label()}: chronyc ({name}): {preview or '(empty)'}", file=sys.stderr)
            counters = _ntp_counters(out)
            server_keyed = bool(_keyed_servers([server]))
            # print(f"DEBUG ntp {target.label()}: {name} counters={counters}")
            # A server given by name: how the box resolved it (an IPv6 address first is a common cause).
            also = _named_server_hint(session, target, name, out) + also
            # The keyed line is there but without the version the key needs.
            no_version = (f"; the keyed NTP line for {name} has no 'version {NTP_KEY_LINE_VERSION}'"
                          if server_keyed and name in versionless else "")
            if server_keyed and _ntpdata_ok(out, [server]) and counters["authenticated"] != "yes":
                # In sync, but not with the key: the keyed line is not in use.
                _fail(target, f"chrony is in sync with {name} but not authenticated with the NTP key after {waited} s "
                              f"(Authenticated: {counters['authenticated'] or '?'}){no_version}; "
                              f"reboot the box or run menu 5 again{also}",
                      code="E17")
            elif counters["seen"] and counters["rx"] > 0 and counters["valid_rx"] == 0:
                # Replies arrive and are thrown away: the path is fine, the key is not.
                _fail(target, f"NTP server replies were rejected for {name} in {waited} s (RX {counters['rx']}, valid RX 0, "
                              f"authenticated {counters['authenticated'] or '?'}){no_version}; check the NTP key, keyType "
                              f"and keyNo on the box and the server{also}", code="E17")
            elif _ntpdata_not_answered(out, [server]):
                # Configured on the box, but no reply: a network path problem, not the setting.
                _fail(target, f"chrony has {name} but got no reply in {waited} s (Stratum 0, Reach 0"
                              f"{', RX 0' if counters['seen'] else ''}); "
                              f"check that this box can reach the NTP server on UDP 123{also}", code="E17")
            else:
                _fail(target, f"chronyc ntpdata did not show {name} in sync after {waited} s{no_version}{also}", code="E17")
            return
        # print(f"DEBUG ntp {target.label()}: verified after {tries} check(s), {waited} s")
        removed = False
        try:
            client = clients.get(int(target.collective))
            if client is not None:
                removed = bool(client.strip_ntp_keys(target.appliance_id))
        except Exception as exc:
            _fail(target, f"NTP verified but the key is still on the appliance: {exc}", code="E11")
            return
        # One line for the box. "key removed" only when a PUT really removed it:
        # the Controller's GET does not return the key, so usually nothing is removed.
        what = "authenticated with the key" if keyed else "in sync"
        print_result(target, f"NTP applied and verified ({what})" + ("; key removed from the appliance document" if removed else ""))
        _VERIFIED.add((int(target.collective), target.appliance_id))
        kept = _KEPT_SERVERS.get((int(target.collective), target.appliance_id)) or []
        if kept:
            silent = _kept_not_answering(session, target, kept, deadline, interval)
            if silent:
                # A warning, not a failure: the new servers are fine, and a kept
                # server may be slow, unreachable by design, or broken.
                print(caution(f"      {target.label()}: WARNING kept NTP server(s) not answering (or not "
                              f"authenticated) after {int(round(time.monotonic() - started))} s: {', '.join(silent)}. "
                              "Check them on the box: sudo chronyc ntpdata <address>", stream=sys.stderr),
                      file=sys.stderr)

    # print(f"DEBUG ntp step4: boxes={[t.label() for t in live]}")
    run_ssh_batch(live, _one, SSH_CONCURRENCY, lambda t, e: _fail(t, str(e), code="E17"))


def _apply(
    selected: List[Target],
    clients: ClientMap,
    collectives: list,
    *,
    overwrite: bool,
    dry_run: bool,
) -> None:
    """Steps 3 and 4: the preview, or the live push then restart and verify.

    A stop (Ctrl+C) during the live run fails every pushed box that was not
    verified yet, then lets the stop reach preview_then_apply's summary.
    """
    if dry_run:
        _preview(selected, clients, collectives, overwrite=overwrite)
        return
    _VERIFIED.clear()
    try:
        live = _push_live(selected, clients, collectives, overwrite=overwrite)
        _restart_and_verify(live, clients, collectives)
    except KeyboardInterrupt:
        # A stop between the push and the check left boxes OK that nothing
        # verified; fail them so the table and the report do not say OK.
        _fail_unverified(selected)
        raise


def _fail_unverified(selected: List[Target]) -> None:
    """After a stop: fail each pushed box (OK) whose step 4 check never passed in this run."""
    for target in selected:
        if target.status == STATUS_OK and (int(target.collective), target.appliance_id) not in _VERIFIED:
            # print(f"DEBUG ntp: {target.label()} stopped before its NTP check")
            _fail(target, UNVERIFIED_TEXT, code="E26")


def _emit_report(
    collectives: list,
    selected: List[Target],
    *,
    overwrite: bool,
    dry_run: bool,
    started_at: str,
) -> None:
    """Run report with hostnames only, no keys."""
    if not (WRITE_RUN_REPORT or DEBUG):
        return
    report = {
        "script": "ntp",
        "started_at": started_at,
        "finished_at": datetime.now(timezone.utc).isoformat(),
        "dry_run": dry_run,
        "overwrite": overwrite,
        "collectives": [
            {
                "index": int(c["index"]),
                "fqdn": c.get("fqdn", ""),
                "agip": c.get("agip", ""),
                "api_username": c["api_username"],
                "ntp_hosts": [s.get("hostname") for s in (c.get("ntp_servers") or [])],
            }
            for c in collectives
        ],
        "ok_count": sum(1 for t in selected if t.status == STATUS_OK),
        "preview_count": sum(1 for t in selected if t.status == STATUS_PREVIEW),
        "failed_count": sum(1 for t in selected if t.status == STATUS_FAILED),
        "targets": [
            report_target_fields(t)
            for t in selected
        ],
    }
    write_json_report("ntp", report)


def _confirm(waiting: List[Target]) -> bool:
    """The apply question: y/N, then a typed YES when the change removes NTP authentication from a server.

    The old key cannot be read back from the Controller, so a key dropped by
    mistake cannot be restored from the toolkit. That is why one y is not
    enough there, with or without CNSA_STRICT. N, Q or Enter cancels.
    """
    if not prompt_yes(f"\n      Apply NTP to {boxes(len(waiting))} now? [y/N]: "):
        return False
    losing = [t for t in waiting if (int(t.collective), t.appliance_id) in _KEY_DROPS]
    if not losing:
        return True
    print("      These keyed servers would be removed or lose their key (no authentication afterwards):",
          file=sys.stderr)
    for t in losing:
        print(f"        {t.label()}: {', '.join(_KEY_DROPS[(int(t.collective), t.appliance_id)])}", file=sys.stderr)
    # print(f"DEBUG ntp: key drops on {len(losing)} box(es), asking for YES")
    if not confirm_typed_yes(f"      Type YES to remove NTP authentication from {boxes(len(losing))} (N cancels): "):
        print("      Cancelled. Nothing was changed.")
        return False
    return True


def main() -> None:
    """Menu 5: login, inventory, add or overwrite, preview, confirm, apply, verify and report."""
    warn_insecure_transport()
    creds = load_credentials(CREDENTIALS_PATH)
    collectives = _parse_collectives(creds)
    require_collectives(collectives)
    prepare_collectives(creds, collectives)
    for col in collectives:
        ensure_ntp_servers(col, creds)
        if not col.get("ntp_servers"):
            halt(
                "E12",
                f"Collective {col.get('index')} has no NTP servers",
                "Add ntp_servers[].hostname (and keyType/keyNo/key) in credentials.json.",
                "Or enter hostname at the NTP prompt. Global ntp_servers apply if the collective list is empty.",
            )
    # print(f"DEBUG ntp: overwrite prompt next, hosts={[c.get('ntp_servers') for c in collectives]}")
    if DEBUG:
        print(f"      DEBUG ntp: collectives={len(collectives)}", file=sys.stderr)

    clients = login_collectives(collectives, step="[1/4]")
    selected = select_appliances(clients, step="[2/4]")
    overwrite = _prompt_merge_mode(clients, selected)
    preview_then_apply(
        selected,
        preview=lambda: _apply(selected, clients, collectives, overwrite=overwrite, dry_run=True),
        apply=lambda go: _apply(go, clients, collectives, overwrite=overwrite, dry_run=False),
        report=lambda dry, at: _emit_report(collectives, selected, overwrite=overwrite, dry_run=dry, started_at=at),
        prompt="Apply NTP to {boxes} now?",
        confirm=_confirm,
    )

    if any(t.status == STATUS_FAILED for t in selected):
        sys.exit(1)


if __name__ == "__main__":
    run_tool(main)
