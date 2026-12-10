"""SSH helpers for configure steps 4 and 7.

  get_engine_id(host, restart_snmpd=True)   — step 4
      Why: localized USM keys (Kul) bind to the SNMP engine ID. SSH uses the
      address found for this box this session (admin hostname, admin IP,
      then the other NIC IPs) so DNS or NAT problems on one name are skipped.
      Live run restarts snmpd so engineIDType 3 is active before reading
      oldEngineID. Dry-run skips restart so preview does not bounce snmpd.
      MAC check proves type-3 (enterprise + 0x03 + eth MAC) per RFC 3411.

  purge_persistent_users(host, [(user, keep_hash), ...])  — step 7 (all users at once)
      Why this exists at all:
        - AppGate API createUser only lands in /etc/snmp/snmpd.conf (via cz-configd).
        - net-snmp's *running* user DB is /var/lib/snmp/snmpd.conf (usmUser lines).
        - If a usmUser row already exists, snmpd ignores createUser on reload —
          so password rotations never apply and walks get Wrong SNMP PDU digest.
      Why stop → sed → start (not sed while running):
        - A live snmpd rewrites persistent conf on shutdown and undoes sed.
      Why wait for keep_hash:
        - createUser is applied asynchronously on start; walking too early
          still sees the old key or an empty DB.
"""
from core.vendor import ensure_package

try:
    import paramiko
except (ImportError, OSError) as _first_error:
    # The first error names the real problem (a refused or missing file);
    # ensure_package stops with E15 and that cause when it still cannot load.
    ensure_package("paramiko", "paramiko", cause=_first_error)
    import paramiko

import re
import shlex
import sys
import time
from typing import Optional, Sequence, Tuple, Union

from config import (
    ENGINE_ID_TYPE,
    ETH_IFACE,
    SNMP_NAME_RE,
    SNMP_PERSISTENT_CONF,
    SNMP_PERSISTENT_CONF_ALT,
    SNMP_RELOAD_DELAY,
    SSH_LOG_PREVIEW,
    SNMPD_STOP_POLL_SEC,
    SNMPD_STOP_RETRIES,
    USM_RECREATE_WAITS,
    USM_SED_RETRIES,
)

from .client import SSHSession, SshCommandError, SshCommandTimeout

OLD_ENGINE_RE = re.compile(r"oldEngineID\s+(?:0x)?([0-9a-fA-F]+)", re.IGNORECASE)
MAC_RE = re.compile(r"link/ether\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})")


class SNMPEngineFetcher(SSHSession):
    """SSH helpers for menu 1 steps 4 and 7: read the engine ID, and purge persistent USM rows."""
    def get_engine_id(
        self, host: Union[str, Sequence[str]], *, restart_snmpd: bool = True, restart_if_stale: bool = False
    ) -> str:
        """Step 4: SSH to the session address (fallbacks in Target.ssh_endpoints). Read oldEngineID, match MAC.

        restart_snmpd=False skips the snmpd bounce (used for DRY_RUN preview).
        restart_if_stale (live, box already pinned in step 3): read without a
        restart, and restart only if the engine ID is not type 3 yet, because a
        pin made earlier takes effect only after snmpd restarts.
        """
        if not self.ssh_user or not self.ssh_password:
            raise ValueError("SSH credentials are required to retrieve the Engine ID")
        return self._with_ssh_endpoints(
            host,
            lambda c: self._configure_and_read_engine_id(
                c, restart_snmpd=restart_snmpd, restart_if_stale=restart_if_stale
            ),
            error="Could not retrieve Engine ID via SSH",
        )

    def purge_persistent_user(
        self, host: Union[str, Sequence[str]], user: str, keep_hash: str = "", drop_others: bool = False
    ) -> None:
        """One user: see purge_persistent_users."""
        self.purge_persistent_users(host, [(user, keep_hash)], drop_others=drop_others)

    def purge_persistent_users(
        self, host: Union[str, Sequence[str]], users: Sequence[Tuple[str, str]], drop_others: bool = False
    ) -> None:
        """Force snmpd to honor the new createUser lines by clearing persistent USM, for every listed user at once.

        users: (name, keep_hash) pairs. keep_hash: after start, wait until this
        hex appears in that user's usmUser row (proves the new localized key was
        written, not a stale row). One stop/clear/start per box for all users:
        a restart per user would bounce snmpd once per user.
        drop_others=True (menu 1 Replace): clear every user's persistent rows, not
        only the listed ones. Replace drops the other users from snmpd.conf; their
        saved rows (with localized keys) used to stay on disk and the users could
        still authenticate. snmpd recreates only the configured users. All rows
        are backed up first and put back if a new key never appears.
        """
        names = [u for u, _k in users]
        if not names:
            return
        for name in names:
            if not re.fullmatch(SNMP_NAME_RE, name):
                raise ValueError(f"Unsafe SNMP username for remote edit: {name!r}")
        # sed and grep read the name as a regex. SNMP_NAME_RE allows ".", which would
        # match any character and delete another user's row ("a.b" also hits "axb").
        pats = {name: name.replace(".", r"\.") for name in names}
        keeps = {}
        for name, keep_hash in users:
            keep = (keep_hash or "").lower()
            keeps[name] = keep if re.fullmatch(r"[0-9a-f]+", keep or "") else ""
        who_all = ", ".join(names)
        # print(f"DEBUG step7: purge users={len(names)} drop_others={drop_others}")

        def _purge(client: paramiko.SSHClient) -> bool:
            # Purges run in parallel. Each line names its box, or the lines cannot be told apart.
            """Runs on the pooled session: stop snmpd, back up and delete the users' persistent rows, start snmpd, and restore the backup if a new key never appears."""
            tag = self._tag() or "snmpd"
            # Must stop first — running snmpd flushes USM back to disk on exit
            # and would resurrect the rows we are about to delete.
            self._log(f"{tag}: Stopping snmpd before editing persistent USM...", noise=True)
            if not self._stop_snmpd(client):
                return False
            paths = (SNMP_PERSISTENT_CONF, SNMP_PERSISTENT_CONF_ALT)
            # Keep these users' current rows so they can be put back if a new key
            # never appears. Without them a failed recreate leaves the box with no
            # SNMP user. The rows hold localized keys and are never printed.
            # A read that times out raises SshCommandTimeout. That is not data:
            # without a real backup nothing is deleted, snmpd is started again,
            # and the box keeps its current users.
            if drop_others:
                grep_rows = "-e '^[[:space:]]*usmUser' -e '^[[:space:]]*createUser'"
                sed_rows = ["/^[[:space:]]*usmUser/d", "/^[[:space:]]*createUser/d"]
                sed_usm = ["/^[[:space:]]*usmUser/d"]
                left_rows = "-e '^[[:space:]]*usmUser'"
            else:
                # Whitespace or end of line after the name (GNU BRE), not \b: "-" and "."
                # end a word, so \b let user SW also delete the line of SW-2 or SW.ro.
                end = "\\([[:space:]]\\|$\\)"
                grep_rows = " ".join(
                    f"-e 'usmUser.*\"{pat}\"' -e 'createUser[[:space:]]\\+{pat}{end}'" for pat in pats.values()
                )
                sed_usm = [f"/usmUser.*\"{pat}\"/d" for pat in pats.values()]
                sed_rows = sed_usm + [f"/createUser[[:space:]]\\+{pat}{end}/d" for pat in pats.values()]
                left_rows = " ".join(f"-e 'usmUser.*\"{pat}\"'" for pat in pats.values())
            # print(f"DEBUG step7: purge scope={'all users' if drop_others else 'listed users'}")
            backup = {}
            for path in paths:
                try:
                    rows = self._sudo(
                        client,
                        f"grep -h {grep_rows} {path} 2>/dev/null || true",
                        check=False,
                    )
                except SshCommandTimeout:
                    rows = None
                # print(f"DEBUG step7: backup read path={path} timed_out={rows is None}")
                if rows is None:
                    print(
                        f"      {tag}: could not read the current usmUser rows (SSH timeout); "
                        "nothing was deleted. Starting snmpd again.",
                        file=sys.stderr,
                    )
                    self._ensure_snmpd_running(client, tag)
                    return False
                lines = [ln for ln in (rows or "").splitlines() if ln.strip() and not ln.startswith("[sudo]")]
                if lines:
                    backup[path] = lines
            # print(f"DEBUG step7: backup files={list(backup)} rows={sum(len(v) for v in backup.values())}")
            # Every return from here on leaves snmpd running and, once rows are
            # deleted, either the new keys or the saved rows in place. A command
            # that fails or stalls part-way used to skip that and could leave snmpd
            # stopped, or the rows gone with nothing put back.
            deleted = False
            try:
                for path in paths:
                    for expr in sed_rows:
                        self._sudo(client, f"sed -i '{expr}' {path} || true", check=False)
                deleted = True
                leftover = ""
                for _try in range(USM_SED_RETRIES):
                    leftover = self._sudo(
                        client,
                        f"grep -h {left_rows} {SNMP_PERSISTENT_CONF} "
                        f"{SNMP_PERSISTENT_CONF_ALT} 2>/dev/null || true",
                        check=False,
                    )
                    if not leftover.strip():
                        break
                    print(
                        f"      {tag}: usmUser still present; retrying delete ({_try + 1}/{USM_SED_RETRIES})...",
                        file=sys.stderr,
                    )
                    for path in paths:
                        for expr in sed_usm:
                            self._sudo(client, f"sed -i '{expr}' {path} || true", check=False)
                if leftover.strip():
                    n_left = len([ln for ln in leftover.splitlines() if ln.strip()])
                    print(
                        f"      {tag}: usmUser still present after purge ({n_left} line(s); keys redacted)",
                        file=sys.stderr,
                    )
                    # print(f"DEBUG step7: leftover usmUser redacted count={n_left}")
                    self._ensure_snmpd_running(client, tag)
                    return False
                self._log(
                    (f"{tag}: Removed persistent usmUser rows for all users. Starting snmpd so createUser can recreate {who_all}..."
                     if drop_others else
                     f"{tag}: Removed persistent usmUser rows for {who_all}. Starting snmpd so createUser can recreate them..."),
                    noise=True,
                )
                if not self._start_snmpd(client):
                    # The rows are already gone. Put the saved ones back (that helper
                    # starts snmpd again), or the box could be left with no SNMP user.
                    print(f"      {tag}: snmpd did not start after the rows were removed; putting the old rows back.",
                          file=sys.stderr)
                    self._restore_usm_rows(client, tag, who_all, backup, all_users=drop_others)
                    return False
                waiting = {name: keep for name, keep in keeps.items() if keep}
                if not waiting:
                    return True
                for attempt in range(1, USM_RECREATE_WAITS + 1):
                    time.sleep(SNMP_RELOAD_DELAY)
                    for name in list(waiting):
                        created = self._sudo(
                            client,
                            f"grep -h 'usmUser.*\"{pats[name]}\"' {SNMP_PERSISTENT_CONF} "
                            f"{SNMP_PERSISTENT_CONF_ALT} 2>/dev/null || true",
                            check=False,
                        )
                        # print(f"DEBUG step7: recreate attempt={attempt} user={name} found={waiting[name] in (created or '').lower()}")
                        if waiting[name] in (created or "").lower():
                            del waiting[name]
                    if not waiting:
                        self._log(f"{tag}: snmpd recreated usmUser {who_all} with the new keys.", noise=True)
                        return True
                    print(
                        f"      {tag}: Waiting for createUser to persist {', '.join(waiting)} "
                        f"(attempt {attempt}/{USM_RECREATE_WAITS})...",
                        file=sys.stderr,
                    )
                print(
                    f"      {tag}: createUser has not written the new key for {', '.join(waiting)} yet; "
                    "leaving the API lines in place.",
                    file=sys.stderr,
                )
                self._restore_usm_rows(client, tag, who_all, backup, all_users=drop_others)
                return False
            except SshCommandError as exc:
                print(f"      {tag}: {exc}", file=sys.stderr)
                if deleted:
                    self._restore_usm_rows(client, tag, who_all, backup, all_users=drop_others)
                else:
                    self._ensure_snmpd_running(client, tag)
                raise

        ok = self._with_ssh_endpoints(
            host,
            _purge,
            error=f"Could not purge persistent SNMP users ({who_all}) via SSH",
        )
        if not ok:
            raise RuntimeError(f"Could not purge persistent SNMP users ({who_all}) via SSH")
        time.sleep(SNMP_RELOAD_DELAY)

    def _restore_usm_rows(self, client: paramiko.SSHClient, tag: str, user: str, backup: dict, all_users: bool = False) -> bool:
        """Put back the rows saved before the purge, so a failed recreate keeps the old user.

        In Replace mode (all_users) the backup holds every user's rows, and the
        messages say so.

        snmpd is stopped first: a running snmpd rewrites the file on exit and would
        drop the rows again. The rows go to the remote shell on stdin, not on the
        command line, because they hold localized keys.
        """
        if not backup:
            print(f"      {tag}: no earlier usmUser rows for '{user}' to restore.", file=sys.stderr)
            # Still make sure snmpd runs: this is also the path after a failed start.
            self._ensure_snmpd_running(client, tag)
            return False
        if not self._stop_snmpd(client):
            print(f"      {tag}: could not stop snmpd to restore '{user}'; the box may have no SNMP user.", file=sys.stderr)
            return False
        ok = True
        for path, lines in backup.items():
            rc, _out = self._sudo_script(
                client,
                f"cat >> {shlex.quote(path)}",
                extra_stdin="\n".join(lines),
            ) or (-1, "")
            # print(f"DEBUG step7: restore path={path} rows={len(lines)} rc={rc}")
            ok = ok and rc == 0
        started = self._ensure_snmpd_running(client, tag)
        if ok and started:
            who = "all users" if all_users else f"'{user}'"
            print(f"      {tag}: put back the previous usmUser rows for {who}; the box keeps its old SNMP keys.", file=sys.stderr)
            return True
        who = "all users" if all_users else f"'{user}'"
        print(f"      {tag}: could not restore the previous usmUser rows for {who}; check SNMP on this box.", file=sys.stderr)
        return False

    def _configure_and_read_engine_id(
        self, client: paramiko.SSHClient, *, restart_snmpd: bool = True, restart_if_stale: bool = False
    ) -> Optional[str]:
        """Live run restarts snmpd first so engineIDType 3 is active, then reads oldEngineID. Preview reads only.

        restart_if_stale: no restart first; one restart and a second read only
        when the engine ID does not match the MAC yet (see get_engine_id).
        """
        tag = self._tag() or "snmpd"
        if restart_snmpd:
            self._log(f"{tag}: restarting snmpd...", noise=True)
            if not self._restart_snmpd(client):
                self._log(f"{tag}: snmpd restart failed")
                return False
            time.sleep(SNMP_RELOAD_DELAY)
        else:
            self._log(f"{tag}: reading oldEngineID (no snmpd restart)", noise=True)

        raw = self._sudo(
            client,
            f"grep -hE '^oldEngineID' {SNMP_PERSISTENT_CONF} "
            f"{SNMP_PERSISTENT_CONF_ALT} 2>/dev/null | tail -n 1",
            check=False,
        )
        match = OLD_ENGINE_RE.search(raw or "")
        if not match:
            self._log(
                f"{tag}: no oldEngineID in {SNMP_PERSISTENT_CONF} "
                f"{(raw or '').strip()[:200]}"
            )
            return False
        engine_id = match.group(1).lower()
        # print(f"DEBUG step4: raw oldEngineID line={raw!r}")
        self._log(f"{tag}: oldEngineID {engine_id}", noise=True)

        mac = self._read_iface_mac(client)
        if not mac:
            self._log(f"{tag}: could not read {ETH_IFACE} MAC")
            return False
        self._log(f"{tag}: {ETH_IFACE} MAC {mac}", noise=True)

        expected_suffix = mac.replace(":", "").lower()
        if not self._engine_id_matches_mac(engine_id, expected_suffix):
            self._log(
                f"{tag}: engine ID is not RFC 3411 type-3 yet "
                f"(expected ...03{expected_suffix}, got {engine_id})"
            )
            if restart_if_stale and not restart_snmpd:
                self._log(f"{tag}: engineIDType 3 is pinned but not active yet; restarting snmpd")
                return self._configure_and_read_engine_id(client, restart_snmpd=True)
            if not restart_snmpd:
                self._log(
                    f"{tag}: dry-run — using current engine ID; live run pins "
                    f"engineIDType {ENGINE_ID_TYPE} then restarts snmpd"
                )
                return engine_id
            return False
        self._log(
            f"{tag}: engine ID matches {ETH_IFACE} MAC", noise=True
        )
        return engine_id

    def _stop_snmpd(self, client: paramiko.SSHClient) -> bool:
        """Stop snmpd and confirm it is down before editing persistent USM. A running snmpd writes its rows back on exit.

        False means nothing may be edited. When the stop could not be
        confirmed (a command failed or stalled), snmpd is started again first:
        it used to return with snmpd possibly stopped and nothing to restart it.
        """
        try:
            for _ in range(SNMPD_STOP_RETRIES):
                self._sudo(client, "systemctl stop snmpd", check=False)
                self._sudo(client, "service snmpd stop", check=False)
                self._sudo(client, "killall -q snmpd || true", check=False)
                time.sleep(SNMPD_STOP_POLL_SEC)
                status = (self._sudo(client, "systemctl is-active snmpd || true") or "").strip()
                if status != "active":
                    return True
        except SshCommandError as exc:
            print(f"      Could not confirm snmpd stopped ({exc}); starting it again.", file=sys.stderr)
            self._ensure_snmpd_running(client, "snmpd")
            return False
        print("      snmpd still active after stop attempts.", file=sys.stderr)
        return False

    def _ensure_snmpd_running(self, client: paramiko.SSHClient, tag: str) -> bool:
        """Best-effort start on a failure path. Never raises: it runs while another error is being handled.

        Without it a failed step could leave SNMP down on the box until someone
        noticed. A start that also fails is said plainly, so the operator checks the box.
        """
        try:
            if self._start_snmpd(client):
                return True
        except SshCommandError as exc:
            # print(f"DEBUG step7: start after failure raised {type(exc).__name__}")
            print(f"      {tag}: starting snmpd again failed ({exc}).", file=sys.stderr)
            return False
        print(f"      {tag}: snmpd is not running after the failure; start it on the box.", file=sys.stderr)
        return False

    def _start_snmpd(self, client: paramiko.SSHClient) -> bool:
        """Start snmpd and confirm it is active, so createUser runs and writes the new key."""
        self._sudo(client, "systemctl start snmpd", check=False)
        status = (self._sudo(client, "systemctl is-active snmpd || true") or "").strip()
        if status == "active":
            return True
        self._sudo(client, "service snmpd start", check=False)
        status = (self._sudo(client, "systemctl is-active snmpd || true") or "").strip()
        return status == "active"

    def _restart_snmpd(self, client: paramiko.SSHClient) -> bool:
        """systemctl first; `service snmpd restart` if the unit is not active."""
        out = self._sudo(client, "systemctl restart snmpd", check=False)
        status = (self._sudo(client, "systemctl is-active snmpd || true") or "").strip()
        if status == "active":
            return True
        print(f"      systemctl restart snmpd: {out.strip()[:SSH_LOG_PREVIEW]}", file=sys.stderr)
        self._sudo(client, "service snmpd restart", check=False)
        status = (self._sudo(client, "systemctl is-active snmpd || true") or "").strip()
        fallback = (self._sudo(client, "service snmpd status || true") or "").lower()
        return status == "active" or "is running" in fallback or "active (running)" in fallback

    def _read_iface_mac(self, client: paramiko.SSHClient) -> Optional[str]:
        """MAC of ETH_IFACE. A type-3 engine ID must end with it (RFC 3411)."""
        iface = shlex.quote(ETH_IFACE)
        output = self._run(client, f"ip -o link show {iface}", check=False)
        match = MAC_RE.search(output or "")
        if match:
            return match.group(1).lower()
        output = self._run(client, f"ip addr show {iface}", check=False)
        match = MAC_RE.search(output or "")
        return match.group(1).lower() if match else None

    @staticmethod
    def _engine_id_matches_mac(engine_id: str, mac_hex: str) -> bool:
        """RFC 3411 type 3: 4-byte enterprise (MSB set) + 0x03 + 6-byte MAC."""
        try:
            raw = bytes.fromhex(engine_id)
        except ValueError:
            return False
        if len(raw) < 11:
            return False
        if raw[4] != ENGINE_ID_TYPE:
            return False
        return raw[5:11].hex() == mac_hex
