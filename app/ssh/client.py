"""Reusable SSH sessions for appliance work.

Password auth first; keyboard-interactive is the fallback some AppGate
boxes require (allowed_types has keyboard-interactive but not password).
kbd-int uses Transport, so host keys are checked with the same policy.
Connect, channel reads, and the exit-status wait use SSH_TIMEOUT.
SSH_STRICT_HOST_KEY follows LAB_MODE. The main thread asks once per appliance before connect. A worker must not ask.
Before parallel work, ssh.prime finds one answering address per box by reading
host keys without a password (all boxes at once, addresses in order within a
box), and keeps it in memory for the session. The host-key store itself
(certs/known_hosts, lookups, saves) is ssh.hostkeys.
"""
from core.utils import REPO_ROOT, cnsa_strict, lookup_addresses, prompt_yes
from core.batch import run_target_batch
from core.checks import is_ip
from core.vendor import ensure_package

try:
    import paramiko
except (ImportError, OSError) as _first_error:
    # The first error names the real problem (a refused or missing file);
    # ensure_package stops with E15 and that cause when it still cannot load.
    ensure_package("paramiko", "paramiko", cause=_first_error)
    import paramiko

import base64
import hashlib
import json
import logging
import os
import threading
import time
import shlex
from contextlib import contextmanager
import socket
import sys
from core.typeahead import getpass  # clears typed-ahead keys before the hidden prompt

logging.getLogger("paramiko").setLevel(logging.CRITICAL)
from typing import Any, Callable, List, Optional, Sequence, Tuple, Union

# SHA-1, CBC, and group14-sha1 are below the SSH STIG floor. Fail closed if the box needs them.
_SSH_DISABLED = {
    "kex": [
        "diffie-hellman-group1-sha1",
        "diffie-hellman-group14-sha1",
        "diffie-hellman-group-exchange-sha1",
    ],
    "ciphers": [
        "3des-cbc",
        "aes128-cbc",
        "aes192-cbc",
        "aes256-cbc",
        "blowfish-cbc",
        "arcfour",
        "arcfour128",
        "arcfour256",
    ],
    "macs": ["hmac-sha1", "hmac-sha1-96", "hmac-md5", "hmac-md5-96"],
    "keys": ["ssh-rsa", "ssh-dss"],
    "pubkeys": ["ssh-rsa", "ssh-dss"],
}


# CNSA_STRICT allow-lists. Everything paramiko offers outside these is disabled.
_CNSA_ALLOW = {
    "ciphers": ("aes256-ctr", "aes256-gcm@openssh.com"),
    "macs": ("hmac-sha2-512", "hmac-sha2-512-etm@openssh.com"),
    "kex": (
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group18-sha512",
    ),
    "keys": ("ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512"),
}
_CNSA_RSA_MIN_BITS = 3072


def _ssh_disabled() -> dict:
    """Algorithms to refuse for this connection: the STIG floor, plus everything outside CNSA when CNSA_STRICT is on."""
    if not cnsa_strict():
        return _SSH_DISABLED
    preferred = {
        "ciphers": paramiko.Transport._preferred_ciphers,
        "macs": paramiko.Transport._preferred_macs,
        "kex": paramiko.Transport._preferred_kex,
        "keys": paramiko.Transport._preferred_keys,
    }
    out = {kind: [a for a in algs if a not in _CNSA_ALLOW[kind]] for kind, algs in preferred.items()}
    out["pubkeys"] = list(out["keys"])
    # print(f"DEBUG cnsa: disabled={ {k: len(v) for k, v in out.items()} }")
    return out


def _cnsa_key_problem(key) -> str:
    """Why this host key is below CNSA, or empty. RSA must be 3072 bits or more."""
    if key is None or not cnsa_strict():
        return ""
    name = key.get_name()
    if name.startswith("rsa") or name == "ssh-rsa":
        bits = key.get_bits()
        if bits < _CNSA_RSA_MIN_BITS:
            return f"host key is RSA-{bits}, below the CNSA minimum of {_CNSA_RSA_MIN_BITS}"
    elif name not in _CNSA_ALLOW["keys"]:
        return f"host key type {name} is not CNSA-grade"
    return ""


def _cnsa_reason(exc: BaseException) -> str:
    """A negotiation failure under CNSA_STRICT gets a plain reason instead of paramiko's text."""
    text = str(exc).lower()
    if cnsa_strict() and ("incompatible" in text or "no acceptable" in text or "no matching" in text):
        return "the box offers no CNSA-grade SSH algorithm (CNSA_STRICT is on)"
    return ""


def _close_channel(stdout) -> None:
    """The session stays open. Each command still needs its channel released."""
    try:
        stdout.channel.close()
    except Exception:
        pass


def _exit_status(stdout, wait: int) -> int:
    """recv_exit_status() waits forever. Bound it to the same SSH timeout."""
    if not stdout.channel.status_event.wait(wait):
        raise TimeoutError("SSH exit status timed out")
    return stdout.channel.recv_exit_status()


from config import (
    DEBUG,
    SSH_AUTH_FAIL_CAP,
    SSH_AUTH_TIMEOUT,
    SSH_LOG_PREVIEW,
    SSH_PORT,
    SSH_STRICT_HOST_KEY,
    SSH_PRIME_TIMEOUT,
    SSH_TIMEOUT,
    SSHBRUTE_WARN_AT,
    REPORTS_DIRNAME,
    SSHBRUTE_WINDOW_SEC,
)
from .hostkeys import (
    _any_stored_key,
    _box_key,
    _known_hosts_path,
    _save_host_key,
    _stored_host_key,
    host_key_store_provisioned,
)


class _LabHostKeyPolicy(paramiko.MissingHostKeyPolicy):
    """LAB_MODE only: accept any host key, never raise, and never print a Python warning.

    The stored keys are not loaded into the login client in lab: paramiko
    refuses a key that differs from a loaded one (BadHostKeyException) before
    any policy runs, so a lab box rebuilt during a session failed its login.
    This policy looks the key up itself instead: quiet when it matches the
    stored key, one DEBUG line (host, key type, SHA-256 fingerprint, all
    public) when it is new or changed. paramiko's WarningPolicy printed the
    library's file path and line number. The key is never saved: lab runs
    must not grow the production pin store.
    """

    def missing_host_key(self, client, hostname, key) -> None:
        """Accept the key; under DEBUG say when it is not the stored one."""
        if not DEBUG:
            return
        try:
            stored = _stored_host_key(hostname, key)
            known = _any_stored_key(hostname) is not None
        except Exception:  # noqa: BLE001 - a lookup problem must not stop a lab login
            stored, known = None, False
        if stored is not None and stored == key:
            return
        digest = base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
        what = "a changed" if known else "a new"
        print(f"      DEBUG ssh: LAB_MODE accepted {what} host key for {hostname} "
              f"({key.get_name()} SHA256:{digest})", file=sys.stderr)


def _addr_is_ip(value: str) -> bool:
    """Prompts name a box by hostname when one exists, not by the last IPv6 tried. Same test as core.checks.is_ip."""
    return is_ip(value)


def _ssh_display_name(addrs: Sequence[str]) -> str:
    """Hostname/FQDN for operator prompts — never the last IPv6 tried."""
    for addr in addrs:
        if addr and not _addr_is_ip(addr):
            return addr
    return addrs[0] if addrs else ""


def _resolved_list(host: str) -> List[str]:
    """DEBUG: the addresses a name resolves to, so a stale DNS record is visible (empty when it fails).

    Same lookup (and cache) as _resolved_addrs: it used to be a second copy
    that asked DNS again.
    """
    return _resolved_addrs(host) or []


# DEBUG: SSH connections per address this run (logins and host-key reads), because
# SSHBRUTE counts connections to port 22. Guarded by its own lock (worker threads).
_CONN_COUNTS: dict = {}
_CONN_LOCK = threading.Lock()


# Session-wide: when each SSH connection to an address was opened (wall clock).
# Unlike the per-run DEBUG counts above, this is not cleared between runs,
# because SSHBRUTE on the box counts across runs too. It is also kept in a
# small owner-only file (addresses and times only), loaded when a run starts
# and saved when it ends, so a toolkit restart (or the restart after a settings
# save) does not forget connections the box still counts.
_CONN_TIMES: dict = {}
_CONN_FILE = os.path.join(REPO_ROOT, REPORTS_DIRNAME, ".ssh-recent.json")
# None until _save_conn_times first checks that reports/ is private; then True
# (write the file) or False (keep the counts in memory for this session).
_conn_dir_ok = None


def _load_conn_times() -> None:
    """Merge the saved connection times (only those still inside twice the window) into this session's. Never raises."""
    now = time.time()
    try:
        with open(_CONN_FILE, encoding="utf-8") as fh:
            saved = json.load(fh)
    except (OSError, ValueError):
        return
    if not isinstance(saved, dict):
        return
    with _CONN_LOCK:
        for addr, times in saved.items():
            if not isinstance(addr, str) or not isinstance(times, list):
                continue
            keep = [float(t) for t in times if isinstance(t, (int, float)) and 0 <= now - float(t) < 2 * SSHBRUTE_WINDOW_SEC]
            if keep:
                _CONN_TIMES[addr] = sorted(set(_CONN_TIMES.get(addr, []) + keep))
    # print(f"DEBUG ssh: loaded recent connection times for {len(saved)} address(es)")


def _save_conn_times() -> None:
    """Write the recent connection times (pruned to twice the window) to the owner-only file. Never raises."""
    now = time.time()
    with _CONN_LOCK:
        data = {a: [t for t in ts if now - t < 2 * SSHBRUTE_WINDOW_SEC] for a, ts in _CONN_TIMES.items()}
    data = {a: ts for a, ts in data.items() if ts}
    global _conn_dir_ok
    from core.fileperm import FilePermError, ensure_private_dir

    try:
        # reports/ made private first: on Windows the file takes its ACL from it.
        # Checked once per session: this runs after every SSH connection, often
        # from worker threads, and a folder that cannot be restricted would
        # otherwise run icacls (up to 30 s) again each time. After a failure the
        # counts stay in memory only, rather than going into an open folder.
        if _conn_dir_ok is None:
            try:
                ensure_private_dir(os.path.dirname(_CONN_FILE))
                _conn_dir_ok = True
            except (OSError, FilePermError):
                _conn_dir_ok = False
        if not _conn_dir_ok:
            return
        tmp = f"{_CONN_FILE}.{os.getpid()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(data).encode("utf-8"))
        finally:
            os.close(fd)
        os.replace(tmp, _CONN_FILE)
    except (OSError, FilePermError):
        pass


def _count_conn(addr: str, kind: str) -> None:
    """Add one connection of kind ("login" or "key read") for addr, to the run's counts and the session's times."""
    now = time.time()
    key = (addr or "?").lower()
    with _CONN_LOCK:
        per = _CONN_COUNTS.setdefault(key, {})
        per[kind] = per.get(kind, 0) + 1
        times = [t for t in _CONN_TIMES.get(key, []) if now - t < 2 * SSHBRUTE_WINDOW_SEC]
        times.append(now)
        _CONN_TIMES[key] = times


def _recent_times(addrs) -> list:
    """Opening times, oldest first, of this computer's connections to any of addrs within SSHBRUTE_WINDOW_SEC (earlier sessions included, from the saved file)."""
    now = time.time()
    with _CONN_LOCK:
        found = [t for a in {str(x or "").lower() for x in addrs if x}
                 for t in _CONN_TIMES.get(a, []) if now - t < SSHBRUTE_WINDOW_SEC]
    return sorted(found)


def _box_addresses(target) -> list:
    """Every address the toolkit may have used for this box (its endpoints and the session pin)."""
    addrs = list(target.ssh_endpoints()) if hasattr(target, "ssh_endpoints") else [str(target)]
    pinned = target.session_ssh_host() if hasattr(target, "session_ssh_host") else ""
    return addrs + ([pinned] if pinned else [])


def recent_connections(target) -> int:
    """This session's SSH connections to the box within SSHBRUTE_WINDOW_SEC."""
    return len(_recent_times(_box_addresses(target)))


def seconds_until_quiet(target) -> float:
    """Seconds until the box is under SSHBRUTE_WARN_AT recent connections again (0 when it already is)."""
    times = _recent_times(_box_addresses(target))
    if len(times) < SSHBRUTE_WARN_AT:
        return 0.0
    oldest_that_matters = times[len(times) - SSHBRUTE_WARN_AT]
    return max(0.0, SSHBRUTE_WINDOW_SEC - (time.time() - oldest_that_matters))


def sshbrute_hint(target) -> str:
    """A plain hint when this computer's own connections (earlier sessions included) probably tripped SSHBRUTE on the box, else "".

    Every address timing out used to say "check SSHBRUTE or a firewall from the
    appliance console", although the box had just accepted logins from this
    session; the cause was the toolkit itself.
    """
    n = recent_connections(target)
    if not n:
        return ""
    return (f"probably SSHBRUTE from this computer's own SSH connections ({n} in the last "
            f"{int(SSHBRUTE_WINDOW_SEC)} s); wait about {int(SSHBRUTE_WINDOW_SEC)} s, then retry")


def _debug_conn_report() -> None:
    """DEBUG: print and clear the per-address connection counts at the end of a run."""
    with _CONN_LOCK:
        counts = dict(_CONN_COUNTS)
        _CONN_COUNTS.clear()
    if not DEBUG or not counts:
        return
    print("      DEBUG ssh connections this run (SSHBRUTE counts these):", file=sys.stderr)
    for addr in sorted(counts):
        parts = ", ".join(f"{n} {k}{'s' if n != 1 else ''}" for k, n in sorted(counts[addr].items()))
        print(f"      DEBUG   {addr}: {parts}", file=sys.stderr)


# DEBUG: agreed key exchange per paramiko transport thread. paramiko drops its
# kex object once the exchange ends; the name survives only in its log line.
_KEX_BY_THREAD: dict = {}


class _KexCapture(logging.Handler):
    """Keep paramiko's "Kex: <name>" log line per transport thread, and nothing else."""

    def emit(self, record: logging.LogRecord) -> None:
        """Store the name; every other paramiko record is dropped (it never reaches the console)."""
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001 - a log record must never break a connection
            return
        if msg.startswith("Kex: "):
            _KEX_BY_THREAD[record.thread] = msg[5:].strip()


def _capture_kex() -> None:
    """DEBUG only, once: let paramiko.transport log DEBUG into _KexCapture alone.

    propagate=False keeps paramiko's own debug and warnings off the console,
    as the CRITICAL level did before. Without DEBUG nothing changes.
    """
    if not DEBUG:
        return
    log = logging.getLogger("paramiko.transport")
    if any(isinstance(h, _KexCapture) for h in log.handlers):
        return
    log.addHandler(_KexCapture())
    log.setLevel(logging.DEBUG)
    log.propagate = False


def _negotiated_ssh(transport) -> str:
    """DEBUG: the crypto this session actually uses, the evidence for CNSA_STRICT on a box."""
    if transport is None:
        return "no transport"
    captured = _KEX_BY_THREAD.pop(getattr(transport, "ident", None), "")
    engine = getattr(transport, "kex_engine", None)
    kex = captured or next(
        (name for name, cls in getattr(transport, "_kex_info", {}).items() if engine is not None and type(engine) is cls),
        type(engine).__name__ if engine is not None else "?",
    )
    return (
        f"cipher={getattr(transport, 'remote_cipher', '?')} mac={getattr(transport, 'remote_mac', '?')} "
        f"kex={kex} hostkey={getattr(transport, 'host_key_type', '?')}"
    )


def _host_resolves(host: str) -> bool:
    """False if DNS fails (Windows 11001). Skip FQDN, try ssh_ip — not a password problem.

    The lookup waits at most SSH_PRIME_TIMEOUT (core.utils.resolve_with_timeout).
    A slow or dead resolver then counts as "no DNS" and the next address (usually
    the admin IP) is tried, instead of stalling the address search on the main
    thread. An IP address resolves at once.
    """
    return _resolved_addrs(host) is not None


def _resolved_addrs(host: str) -> Optional[List[str]]:
    """The IP addresses host stands for: [host] for an IP, the DNS answer for a name, None when it does not resolve.

    The address walk uses it to skip an entry that reaches an IP already tried
    in the same pass (an admin name and the admin IP are usually the same
    box address), so one dead address is not timed out twice and SSHBRUTE
    does not count a second connection. Same time limit as _host_resolves.
    """
    # print(f"DEBUG dns: resolve {host!r}")
    name = (host or "").strip()
    if name.startswith("[") and name.endswith("]"):
        name = name[1:-1]
    if not name:
        return None
    if _addr_is_ip(name):
        return [name.split("%", 1)[0].lower()]
    # Shared, cached lookup (core.utils): the probe, the walk and the SNMP walk reuse one answer.
    return lookup_addresses(name, SSH_PRIME_TIMEOUT)


_ssh_progress_active = False

# Per-run SSH session pool (see ssh_session_pool). None when no menu run owns one.
# Keyed by (user, sha256 of the password, address). A session is taken out while a
# step uses it, so two workers never share one channel set.
_POOL: Optional[dict] = None
_POOL_LOCK = threading.Lock()
_POOL_KEEPALIVE_SEC = 15
# Seconds to wait for a pooled session to open a test channel before it is
# treated as dead and replaced by a new login.
_POOL_PROBE_SEC = 5


@contextmanager
def ssh_session_pool():
    """One SSH login per box for a whole menu run instead of one per step.

    Every login counts toward SSHBRUTE on the box. With the pool, menu 1 reads the
    engine ID and later purges USM on the same session, and menu 5 restarts the
    NTP service and verifies on the same one. All pooled sessions are closed when
    the run ends, including on Ctrl+C or an error. A nested call reuses the pool.
    """
    global _POOL, _auth_failures
    with _POOL_LOCK:
        owner = _POOL is None
        if owner:
            _POOL = {}
            # Each menu run gets its own wrong-password budget. The count used to
            # last the whole toolkit session, so after SSH_AUTH_FAIL_CAP misses no
            # later run offered the retry. One run still stops before SSHBRUTE.
            _auth_failures = 0
    if owner:
        _load_conn_times()
    try:
        yield
    finally:
        if owner:
            with _POOL_LOCK:
                clients, _POOL = list((_POOL or {}).values()), None
            # print(f"DEBUG ssh pool: closing {len(clients)} session(s)")
            _debug_conn_report()
            _save_conn_times()
            for client in clients:
                try:
                    client.close()
                except Exception:  # noqa: BLE001 - closing must not fail the run
                    pass


def _pool_key(user: str, password: str, addr: str):
    """The password is hashed: a different password (menu 4 verify) must get its own login."""
    return (user or "", hashlib.sha256((password or "").encode("utf-8")).hexdigest(), (addr or "").lower())


def _pool_take(key):
    """Check a live session out of the pool, or None. A dead one is closed and dropped.

    is_active() is paramiko's local view: a session the box or a firewall
    dropped without a FIN still reads as active until a keepalive fails, so
    the first channel open on a returned session can still fail.
    """
    if key is None:
        return None
    with _POOL_LOCK:
        client = (_POOL or {}).pop(key, None)
    if client is None:
        return None
    transport = client.get_transport()
    if transport is not None and transport.is_active():
        return client
    # The box dropped the idle session; a new login replaces it.
    # print(f"DEBUG ssh pool: dropped dead session for {key[2]}")
    try:
        client.close()
    except Exception:  # noqa: BLE001
        pass
    return None


def _channel_opens(client) -> bool:
    """True when a pooled session can still open a channel. Nothing is run on the box.

    _pool_take only sees paramiko's local state, so a session the box or a
    firewall dropped silently passed and the step's first command failed.
    That counted as a drop mid-step and failed the box, although nothing had
    run. Opening and closing one channel first proves the session works.
    """
    transport = client.get_transport()
    if transport is None or not transport.is_active():
        return False
    try:
        channel = transport.open_session(timeout=_POOL_PROBE_SEC)
    except (paramiko.SSHException, OSError, EOFError, TimeoutError):
        return False
    try:
        channel.close()
    except (paramiko.SSHException, OSError, EOFError):
        pass
    return True


def _pool_put(key, client) -> bool:
    """Return a session to the pool. False when there is no pool (the caller closes it)."""
    if key is None:
        return False
    transport = client.get_transport()
    if transport is None or not transport.is_active():
        return False
    with _POOL_LOCK:
        if _POOL is None:
            return False
        old = _POOL.pop(key, None)
        _POOL[key] = client
    if old is not None and old is not client:
        try:
            old.close()
        except Exception:  # noqa: BLE001
            pass
    return True


class SshCommandError(RuntimeError):
    """A command on the box failed (exit other than 0 or 1) when the caller asked for checking. Not an OSError on purpose."""


class SshCommandTimeout(SshCommandError):
    """A command on the box did not finish within its wait. Its output is not data, so nothing may treat it as success."""


def _command_label(command: str) -> str:
    """The first words of a command for an error line: without "sudo -S", capped, never stdin (where the password goes)."""
    text = " ".join(str(command or "").split())
    for prefix in ("sudo -S ", "sudo -n "):
        if text.startswith(prefix):
            text = text[len(prefix):]
    return text[:60] + ("..." if len(text) > 60 else "")


def _strip_sudo_prompt(text: str) -> str:
    """stderr without sudo's "[sudo] password for ..." prompt line, which says nothing about the failure."""
    return " ".join(ln.strip() for ln in (text or "").splitlines() if ln.strip() and not ln.startswith("[sudo]"))


class SSHSession:
    """One user and password for SSH work on appliances. Address order, host-key policy and retry rules live here so every tool behaves the same."""
    def __init__(self, ssh_user: str, ssh_password: str) -> None:
        """Fail kind and reason come from the last attempt, and the label tags log lines with the appliance."""
        self.ssh_user = ssh_user
        self.ssh_password = ssh_password
        self._ssh_fail_kind = ""
        self._log_label = ""
        self._last_reason = ""
        self._tls = threading.local()

    @staticmethod
    def _unwrap(host: Any) -> Tuple[Any, List[str]]:
        """Accept a Target (use its address list and pin), one address, or a list of addresses."""
        if getattr(host, "ssh_endpoints", None) is not None and not isinstance(
            host, (str, bytes, list, tuple)
        ):
            return host, [h for h in host.ssh_endpoints() if h]
        if isinstance(host, str):
            return None, [host] if host else []
        return None, [h for h in host if h]

    @staticmethod
    def _pin(target: Any, addr: str) -> None:
        """Later steps and later menus in this session go straight to this address."""
        if target is None or not addr:
            return
        if hasattr(target, "pin_ssh_host"):
            target.pin_ssh_host(addr)
        else:
            target.ssh_ok_host = addr

    def _set_log_label(self, target: Any) -> None:
        """Every log line names its appliance, because SSH work runs in parallel."""
        self._log_label = ""
        if target is not None and hasattr(target, "label"):
            self._log_label = target.label() or ""

    def _tag(self, addr: str = "") -> str:
        """Log prefix: appliance label plus the address being tried."""
        if self._log_label and addr:
            return f"{self._log_label} {addr}"
        return self._log_label or addr

    def _mark_ssh(self, kind: str, reason: str) -> None:
        """Record the connect result. A prime thread keeps its own copy so two probes do not overwrite each other."""
        self._ssh_fail_kind = kind
        self._last_reason = reason
        box = getattr(self._tls, "box", None)
        if isinstance(box, dict):
            box["kind"] = kind
            box["reason"] = reason

    def _log(self, msg: str, *, noise: bool = False) -> None:
        """DEBUG: every line, uncolored. Otherwise hide noise; color only the status word."""
        if noise and not DEBUG:
            return
        if DEBUG:
            print(f"      {msg}", file=sys.stderr)
            return
        # No newline before the line: batch output is buffered per box and printed
        # after the progress counter line is cleared (core.batch.run_target_batch).
        from core.color import fail, ok, warn

        low = msg.lower()
        if msg.endswith(" ok") or low.endswith(" ok"):
            painted = msg[: msg.rfind(" ")] + " " + ok("ok")
        elif "auth failed" in low:
            painted = msg.replace("auth failed", fail("auth failed"))
        elif "timeout" in low:
            idx = low.rfind("timeout")
            painted = msg[:idx] + warn("timeout") + msg[idx + 7 :]
        else:
            painted = msg
        print(f"      {painted}", file=sys.stderr)

    def _apply_host_key_policy(self, client: paramiko.SSHClient) -> None:
        """SSH_STRICT_HOST_KEY follows LAB_MODE. Strict rejects unknown keys. Lab accepts any.

        Lab does not load the stored keys into the client (a changed key would
        then be refused before any policy runs); _LabHostKeyPolicy compares
        with the store itself, stays quiet on a match and prints one DEBUG
        line for a new or changed key, without paramiko's Python warning.
        """
        if not SSH_STRICT_HOST_KEY:
            client.set_missing_host_key_policy(_LabHostKeyPolicy())
            return
        if not host_key_store_provisioned():
            raise paramiko.SSHException(
                "SSH_STRICT_HOST_KEY is on. Set SSH_KNOWN_HOSTS or ssh_host_keys "
                "before connecting. Unknown keys are not accepted."
            )
        path = _known_hosts_path()
        try:
            client.load_host_keys(path)
        except OSError as exc:
            raise paramiko.SSHException(f"Could not load known_hosts {path}: {exc}") from exc
        # System known_hosts is not the production pin. A planted key there must not pass.
        client.set_missing_host_key_policy(paramiko.RejectPolicy())

    def _with_ssh(self, ip: str, fn, timeout: Optional[int] = None, fresh: bool = False):
        """Open an SSH session, run *fn(client)*, then close it or return it to the run's pool.

        Password auth first; keyboard-interactive is the fallback some
        AppGate boxes require. Inside ssh_session_pool a live session for the
        same user, password and address is reused (no new login). A session is
        checked for life before fn runs, and this call runs fn at most once.
        An SSHException or OSError raised once fn has started (a session
        dropped mid-step) returns False, "connected but failed": the next
        address is not tried, so the work never runs twice on one box.
        fresh=True always opens a new login and does not pool it (harden's
        recheck after the cz-configd restart).
        """
        key = None if (fresh or _POOL is None) else _pool_key(self.ssh_user, self.ssh_password, ip)
        client = _pool_take(key)
        if client is not None and not _channel_opens(client):
            # Dead before any command: a new login on this address is safe.
            self._log(f"{self._tag(ip)} pooled session no longer answers; new login", noise=True)
            # print(f"DEBUG ssh pool: probe failed for {ip}")
            try:
                client.close()
            except Exception:  # noqa: BLE001 - the session is already gone
                pass
            client = None
        reused = client is not None
        keep = False
        # Set once fn runs: a connection error after that is a failed step on this
        # box, not a connect miss, so the next address must not run fn again.
        started = False
        if not reused:
            client = paramiko.SSHClient()
            self._apply_host_key_policy(client)
        wait = SSH_TIMEOUT if timeout is None else timeout
        try:
            if not reused:
                _count_conn(ip, "login")
                _capture_kex()
                client.connect(
                    hostname=ip,
                    port=SSH_PORT,
                    username=self.ssh_user,
                    password=self.ssh_password,
                    timeout=wait,
                    allow_agent=False,
                    look_for_keys=False,
                    auth_timeout=min(wait, SSH_AUTH_TIMEOUT),
                    disabled_algorithms=_ssh_disabled(),
                )
                if key is not None:
                    transport = client.get_transport()
                    if transport is not None:
                        # Keeps the session alive between steps (engine read, then purge).
                        transport.set_keepalive(_POOL_KEEPALIVE_SEC)
            if reused:
                self._log(f"{self._tag(ip)} reused pooled session (no new login)", noise=True)
            else:
                self._log(f"{self._tag(ip)} new login; {_negotiated_ssh(client.get_transport())}", noise=True)
            self._mark_ssh("", "ok")
            started = True
            result = fn(client)
            keep = key is not None
            return result
        except paramiko.BadAuthenticationType as exc:
            allowed = [str(a).lower() for a in (exc.allowed_types or [])]
            if "keyboard-interactive" in allowed:
                self._log(
                    f"{self._tag(ip)}: password not offered; keyboard-interactive",
                    noise=True,
                )
                return self._with_ssh_keyboard_interactive(ip, fn)
            if "password" not in allowed:
                self._mark_ssh("keyonly", "key-only")
                return None
            self._mark_ssh("auth", "auth failed")
            return None
        except paramiko.AuthenticationException:
            self._mark_ssh("auth", "auth failed")
            return None
        except paramiko.BadHostKeyException:
            self._mark_ssh("hostkey", "host key mismatch")
            return None
        except (socket.gaierror, OSError, socket.timeout, TimeoutError) as exc:
            if started:
                return self._dropped_mid_step(ip, exc)
            self._ssh_fail_kind = "network"
            self._last_reason = ssh_failure_kind(exc)
            self._log(f"{self._tag(ip)} {type(exc).__name__}: {exc}", noise=True)
        except paramiko.SSHException as exc:
            if started:
                return self._dropped_mid_step(ip, exc)
            cnsa = _cnsa_reason(exc)
            if cnsa:
                self._mark_ssh("cnsa", cnsa)
            elif "host key" in str(exc).lower():
                self._mark_ssh("hostkey", "host key mismatch")
            elif self._ssh_fail_kind != "hostkey":
                self._mark_ssh("network", ssh_failure_kind(exc))
            self._log(
                f"{self._tag(ip)} {type(exc).__name__}: {str(exc)[:SSH_LOG_PREVIEW]}",
                noise=True,
            )
        finally:
            if not (keep and _pool_put(key, client)):
                try:
                    client.close()
                except OSError:
                    pass
        return None

    def _dropped_mid_step(self, ip: str, exc: BaseException) -> bool:
        """The session failed after the work started: record it and return False ("connected but failed").

        Returning None here made _with_ssh_endpoints try the next address and
        run the same work again (a second snmpd restart, ACAS script or password
        set on the same box).
        """
        self._mark_ssh("dropped", "session dropped mid-step")
        # print(f"DEBUG ssh: {ip} dropped mid-step ({type(exc).__name__})")
        self._log(f"{self._tag(ip)} session dropped mid-step: {type(exc).__name__}: {str(exc)[:SSH_LOG_PREVIEW]}")
        return False

    def _verify_transport_host_key(self, client, ip: str, remote_key) -> None:
        """Transport.connect skips SSHClient host-key checks — apply the same policy.

        Why a stored match returns here: this path does not repeat the CNSA size
        check. That check runs when the address is first found. A later login
        that skips that search must not treat a stored match as a new approval.
        """
        known = client.get_host_keys()
        name = remote_key.get_name()
        entry = known.lookup(ip)
        stored = entry.get(name) if entry is not None else None
        # print(f"DEBUG ssh: kbd-int hostkey name={name!r} known={stored is not None} bits={getattr(remote_key, 'get_bits', lambda: 0)()}")
        if stored is not None:
            if stored != remote_key:
                self._ssh_fail_kind = "hostkey"
                raise paramiko.SSHException(f"Host key mismatch for {ip}")
            return
        client._policy.missing_host_key(client, ip, remote_key)

    def _with_ssh_keyboard_interactive(self, ip: str, fn):
        """Password-auth fallback. TCP connect uses SSH_TIMEOUT so a dead IP cannot hang."""
        def handler(title, instructions, prompt_list):
            """Answers only a prompt that asks for a password; any other prompt gets an empty reply so the password is never sent to an unexpected question."""
            responses = []
            for prompt in prompt_list:
                if "password" in prompt[0].lower():
                    responses.append(self.ssh_password)
                else:
                    responses.append("")
            return responses

        transport = None
        sock = None
        started = False  # see _with_ssh: an error after fn started is not a connect miss
        client = paramiko.SSHClient()
        self._apply_host_key_policy(client)
        try:
            _count_conn(ip, "login")
            _capture_kex()
            sock = socket.create_connection((ip, SSH_PORT), timeout=SSH_TIMEOUT)
            sock.settimeout(SSH_TIMEOUT)
            transport = paramiko.Transport(sock, disabled_algorithms=_ssh_disabled())
            transport.banner_timeout = SSH_TIMEOUT
            transport.auth_timeout = SSH_AUTH_TIMEOUT
            transport.start_client(timeout=SSH_TIMEOUT)
            remote_key = transport.get_remote_server_key()
            self._verify_transport_host_key(client, ip, remote_key)
            transport.auth_interactive(self.ssh_user, handler)
            self._log(f"{self._tag(ip)} new login (keyboard-interactive); {_negotiated_ssh(transport)}", noise=True)
            self._mark_ssh("", "ok")
            client._transport = transport
            started = True
            return fn(client)
        except paramiko.AuthenticationException:
            self._ssh_fail_kind = "auth"
            self._last_reason = "auth failed"
            # print(f"DEBUG ssh: kbd-int auth failed ip={ip!r}")
        except (paramiko.SSHException, OSError, socket.timeout, TimeoutError) as exc:
            if started:
                return self._dropped_mid_step(ip, exc)
            if not self._ssh_fail_kind:
                self._mark_ssh("network", ssh_failure_kind(exc))
            self._log(
                f"{self._tag(ip)} keyboard-interactive {type(exc).__name__}: {exc}",
                noise=True,
            )
        finally:
            try:
                client.close()
            except OSError:
                pass
            if transport is not None:
                try:
                    transport.close()
                except OSError:
                    pass
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        return None

    def _with_ssh_endpoints(
        self,
        host: Union[str, Sequence[str]],
        fn,
        *,
        error: str = "SSH failed",
        prompt_password: bool = True,
        fresh: bool = False,
    ):
        """Try the session address first, then the rest of the list, one pass.

        None = connect miss, try the next address. If the address remembered
        for this session stopped answering, the walk goes on down the list and
        pins the first one that works.
        False = connected but the work failed — do not retry the other NIC
        (that would bounce snmpd / re-run ACAS on the same box).
        Auth failure stops the IP walk (same wrong password on every NIC
        trips SSHBRUTE). Main thread may then ask for a new password.
        A host-key mismatch also stops: the box gets no password on any address.
        A fallback address only gets the password once it shows the same key
        as an address already approved for this box.
        If every address misses, the session address is forgotten so the next
        menu run searches again.
        """
        target, addrs = self._unwrap(host)
        self._set_log_label(target)
        if not addrs:
            raise ValueError("No SSH endpoint")
        self._ssh_fail_kind = ""
        label = _ssh_display_name(addrs)
        if target is not None:
            label = target.label() or label
        last = addrs[-1]
        auth_hit = ""
        tried_ips: set = set()  # IPs already tried in this pass
        for i, addr in enumerate(addrs):
            ips = _resolved_addrs(addr)
            if ips is None:
                self._log(f"{self._tag(addr)} skip (no DNS)", noise=True)
                continue
            if ips and set(ips) <= tried_ips:
                # print(f"DEBUG ssh_endpoints: {addr} -> {ips} already tried")
                self._log(f"{self._tag(addr)} skip (same address as one already tried)", noise=True)
                continue

            if i > 0 and not _login_allowed(addr, addrs[:i]):
                self._log(f"{self._tag(addr)} skip (no answer or a different host key)", noise=True)
                continue

            last = addr
            tried_ips.update(ips)
            # print(f"DEBUG ssh_endpoints: {self._tag(addr)} try {i + 1}/{len(addrs)}")
            result = self._with_ssh(addr, fn, fresh=fresh)
            if result is False:
                why = "; session dropped mid-step" if self._ssh_fail_kind == "dropped" else ""
                raise ValueError(f"{error} (connected but failed{why}) ({label or addr})")
            if result is not None:
                if DEBUG:
                    self._log(f"{self._tag(addr)} ok")
                self._pin(target, addr)
                return result
            self._log(f"{self._tag(addr)} {self._last_reason or self._ssh_fail_kind or 'fail'}")
            if self._ssh_fail_kind in ("auth", "keyonly"):
                if self._ssh_fail_kind == "auth":
                    _note_auth_fail()
                auth_hit = addr
                self._pin(target, addr)
                break
            if self._ssh_fail_kind in ("hostkey", "cnsa"):
                break
            if i + 1 < len(addrs):
                self._log(f"{self._tag(addr)} trying next", noise=True)
        if self._ssh_fail_kind in ("network", "") and target is not None and hasattr(target, "forget_ssh_host"):
            target.forget_ssh_host()
        if (
            prompt_password
            and self._ssh_fail_kind == "auth"
            and _auth_retry_allowed()
            and threading.current_thread() is threading.main_thread()
        ):
            new_pw = prompt_retry_ssh_password(label or last)
            if new_pw:
                self.ssh_password = new_pw
                retry_host = target if target is not None else (
                    [auth_hit] + [a for a in addrs if a != auth_hit] if auth_hit else addrs
                )
                return self._with_ssh_endpoints(
                    retry_host, fn, error=error, prompt_password=False, fresh=fresh
                )
        kind = self._ssh_fail_kind or "network"
        # The kind tag stays first, for ssh_failure_reason; a network failure also
        # carries its ssh_failure_kind word, so the message names what happened.
        why = f": {self._last_reason}" if kind == "network" and self._last_reason else ""
        raise ValueError(f"{error} ({kind}) ({label or last}){why}")

    def _sudo_skips_password(self, client: paramiko.SSHClient) -> bool:
        """True when sudo -n works. The SSH password must not share that stdin."""
        try:
            _stdin, stdout, _stderr = client.exec_command("sudo -n true", timeout=10)
            stdout.channel.settimeout(10)
            try:
                return _exit_status(stdout, 10) == 0
            finally:
                _close_channel(stdout)
        except (OSError, TimeoutError, socket.timeout):
            return False

    def check_login(self, host: Any, error: str = "SSH test login failed") -> str:
        """Log in once and run `id -un`; returns the remote user name (menu C test login).

        No sudo and no change on the box. A wrong password fails without the
        retry prompt (the operator is editing that password), so a test costs
        one SSHBRUTE count per address tried, not a retry loop.
        """
        # print(f"DEBUG ssh test: {getattr(host, 'label', lambda: host)()}")
        out = self._with_ssh_endpoints(
            host,
            lambda c: self._run(c, "id -un", check=False),
            error=error,
            prompt_password=False,
            fresh=True,
        )
        return (out or "").strip()

    def _sudo(self, client: paramiko.SSHClient, command: str, check: bool = True) -> str:
        """Always writes the SSH password. The script path probes sudo -n first so a NOPASSWD window does not leave the password on stdin."""
        return self._run(client, f"sudo -S {command}", sudo=True, check=check)

    def _sudo_script(
        self,
        client: paramiko.SSHClient,
        script: str,
        timeout: Optional[int] = None,
        extra_stdin: str = "",
    ) -> Optional[Tuple[int, str]]:
        """Run a script under sudo. If sudo -n works the password is not written, so it is never left on stdin for the script to read."""
        wait = SSH_TIMEOUT if timeout is None else timeout
        nopass = self._sudo_skips_password(client)
        # print(f"DEBUG sudo: nopass={nopass}")
        if nopass:
            cmd = f"sudo -n bash -c {shlex.quote(script)}"
        else:
            cmd = f"sudo -S bash -c {shlex.quote(script)}"
        stdin, stdout, stderr = client.exec_command(cmd, timeout=wait)
        stdout.channel.settimeout(wait)
        stderr.channel.settimeout(wait)
        if not nopass:
            stdin.write(self.ssh_password + "\n")
        if extra_stdin:
            if not extra_stdin.endswith("\n"):
                extra_stdin += "\n"
            stdin.write(extra_stdin)
        stdin.flush()
        try:
            stdin.channel.shutdown_write()
        except Exception:
            pass
        try:
            output = stdout.read().decode("utf-8", errors="replace")
            err_output = stderr.read().decode("utf-8", errors="replace")
            exit_status = _exit_status(stdout, wait)
        except (OSError, TimeoutError, socket.timeout) as exc:
            print(
                f"      SSH script timed out or failed ({type(exc).__name__}): {exc}",
                file=sys.stderr,
            )
            return (-1, f"timeout:{type(exc).__name__}")
        finally:
            _close_channel(stdout)
        # if DEBUG:
        #     print(f"DEBUG sudo_script rc={exit_status} out={(output or '')[:80]!r}", file=sys.stderr)
        if DEBUG:
            print(
                f"      DEBUG sudo_script rc={exit_status} "
                f"out={(output or '')[:SSH_LOG_PREVIEW]!r} "
                f"err={(err_output or '')[:SSH_LOG_PREVIEW]!r}",
                file=sys.stderr,
            )
        return exit_status, (output + "\n" + err_output).strip()

    def _run(
        self,
        client: paramiko.SSHClient,
        command: str,
        sudo: bool = False,
        check: bool = True,
        timeout: Optional[int] = None,
    ) -> str:
        """Run one command and return its output. Exit 1 is not a failure: some appliance helpers use it for a skipped step.

        A command that does not finish within the wait raises
        SshCommandTimeout, and with check=True an exit other than 0 or 1
        raises SshCommandError. Before, a timeout came back as the text
        "timeout", which every caller had to recognise: one that did not
        (a cz-customization restart, the menu C test login) reported success,
        and a failed exit was only printed. Neither is an OSError, so the
        session is not mistaken for one that dropped, and the address walk
        does not run the step again on another address.
        """
        wait = SSH_TIMEOUT if timeout is None else timeout
        stdin, stdout, stderr = client.exec_command(command, timeout=wait)
        stdout.channel.settimeout(wait)
        stderr.channel.settimeout(wait)
        if sudo:
            stdin.write(self.ssh_password + "\n")
            stdin.flush()
        try:
            output = stdout.read().decode("utf-8", errors="replace")
            err_output = stderr.read().decode("utf-8", errors="replace")
            exit_status = _exit_status(stdout, wait)
        except (socket.timeout, TimeoutError, OSError) as exc:
            # print(f"DEBUG ssh: command stalled ({type(exc).__name__}) after {wait} s")
            raise SshCommandTimeout(
                f"SSH command did not finish within {wait} s ({_command_label(command)})"
            ) from exc
        finally:
            _close_channel(stdout)
        if check and exit_status not in (0, 1):
            # Only the command's first words and its stderr; the password goes on stdin, never here.
            raise SshCommandError(
                f"SSH command failed with exit {exit_status} ({_command_label(command)}): "
                f"{_strip_sudo_prompt(err_output)[:SSH_LOG_PREVIEW]}"
            )
        # if DEBUG:
        #     print(f"DEBUG ssh: cmd={command!r} rc={exit_status} out={output[:80]!r}", file=sys.stderr)
        return output


# The words ssh_failure_kind can return for a network-level failure, longest first
# so "SSH banner timed out" is matched before "timed out". core.run uses this list
# to word its messages, so every step and every menu says the same thing.
SSH_FAILURE_WORDS = (
    "SSH handshake failed",
    "SSH banner timed out",
    "connection refused",
    "connection reset",
    "network error",
    "unreachable",
    "timed out",
    "no DNS",
)


def ssh_failure_kind(exc: BaseException) -> str:
    """One name for an SSH connect failure, used by the address search and by every SSH session.

    Before, the address search said "timed out" and a session said "timeout"
    (and "unreachable" or the exception type) for the same failure, so the
    operator saw two wordings depending on the step. The name tells a firewall
    or SSHBRUTE drop (timed out) from a stopped sshd (connection refused) and a
    dropped connection (reset, handshake failed). No password is on this path,
    so the text never holds a secret.
    """
    text = str(exc).lower()
    if isinstance(exc, (socket.timeout, TimeoutError)) or "timed out" in text:
        if isinstance(exc, paramiko.SSHException):
            return "SSH banner timed out"
        return "timed out"
    if isinstance(exc, socket.gaierror) or "getaddrinfo" in text or "11001" in text:
        return "no DNS"
    if isinstance(exc, ConnectionRefusedError):
        return "connection refused"
    if isinstance(exc, ConnectionResetError):
        return "connection reset"
    if isinstance(exc, paramiko.SSHException):
        if "timeout" in text:
            return "SSH banner timed out"
        return "SSH handshake failed"
    if "10051" in text or "unreachable" in text:
        return "unreachable"
    if isinstance(exc, OSError):
        return f"network error ({exc.strerror or type(exc).__name__})"
    return type(exc).__name__


def _read_remote_host_key(host: str, timeout: int = SSH_PRIME_TIMEOUT):
    """Read the server key without authenticating. A password here would spend a lockout attempt.

    Returns (key, cnsa_reason, kind). key is None on any failure; cnsa_reason is
    set only when CNSA_STRICT refused the algorithms (no other address can do
    better), and kind names the failure (timed out, connection refused, ...).
    The reason travels with the result because SSH worker threads call this too:
    a shared "last error" could be overwritten by another thread before it is read.
    """
    sock = None
    transport = None
    _count_conn(host, "key read")
    try:
        sock = socket.create_connection((host, SSH_PORT), timeout=timeout)
        transport = paramiko.Transport(sock, disabled_algorithms=_ssh_disabled())
        transport.start_client(timeout=timeout)
        return transport.get_remote_server_key(), "", ""
    except (OSError, paramiko.SSHException) as exc:
        kind = ssh_failure_kind(exc)
        # print(f"DEBUG key read: host={host} kind={kind!r} exc={type(exc).__name__}")
        return None, _cnsa_reason(exc), kind
    finally:
        if transport is not None:
            try:
                transport.close()
            except OSError:
                pass
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _login_allowed(host: str, pinned: list) -> bool:
    """Send the password only if this address already has a saved key, or presents that same key.

    One unauthenticated key read per fallback address. A timeout there returns
    False, so a dead NIC is skipped without a password attempt.
    """
    if _any_stored_key(host) is not None:
        return True
    expected = _box_key(pinned)
    if expected is None:
        return True
    remote, _reason, _kind = _read_remote_host_key(host)
    if remote is not None and remote == expected:
        _save_host_key(host, remote)
        return True
    return False


def ssh_password_for(target, col: dict) -> str:
    """A retry password the operator typed for this box wins over the credentials file."""
    override = getattr(target, "ssh_password_override", None)
    if override:
        return override
    return col.get("ssh_password") or ""


_auth_failures = 0


def _auth_retry_allowed() -> bool:
    """A wrong password must fail before SSHBRUTE drops this host."""
    return _auth_failures < SSH_AUTH_FAIL_CAP


def _note_auth_fail() -> None:
    """Count wrong-password attempts across the run so retries stop before the appliance lockout."""
    global _auth_failures
    _auth_failures += 1


def prompt_retry_ssh_password(label: str) -> str:
    """Wrong password on a reachable box. Main thread only. Empty = skip host."""
    # print(f"DEBUG ssh: password retry prompt for {label}")
    if not prompt_yes(f"      SSH password failed for {label}. Try a different password? [y/N]: "):
        return ""
    while True:
        if not sys.stdin.isatty():
            raise RuntimeError("Password prompt requires a terminal")
        pw = getpass(f"      SSH Password ({label}): ").strip()
        if not pw:
            if prompt_yes("      Empty password. Skip this host? [y/N]: "):
                return ""
            continue
        confirm = getpass(f"      SSH Password confirm ({label}): ").strip()
        if pw != confirm:
            print("      Passwords did not match. Try again.", file=sys.stderr)
            continue
        return pw


def run_ssh_batch(
    targets: list,
    worker: Callable,
    concurrency: int,
    on_fail: Callable,
) -> None:
    """Pool first. Quiet mode: SSH n/N. DEBUG: every host line, no counter.
    Failures retry on the main thread with a password prompt.
    """
    failed = []

    def _capture(target, exc) -> None:
        """Collect worker failures for the main thread, which alone may prompt for a retry password."""
        failed.append((target, exc))

    def _progress(done: int, n: int) -> None:
        """One-line SSH n/N counter when DEBUG is off; DEBUG prints every try instead, so the counter would only interleave."""
        global _ssh_progress_active
        if DEBUG or n < 2:
            return
        _ssh_progress_active = done < n
        sys.stderr.write(f"\r      SSH {done}/{n}")
        sys.stderr.flush()
        if done >= n:
            sys.stderr.write("\n")
            sys.stderr.flush()

    try:
        run_target_batch(targets, worker, concurrency, _capture, progress=_progress)
    except BaseException:
        # The batch ended early (Ctrl+C or an error). Record every failure it
        # collected, so the report shows those boxes as failed, not unreached;
        # no retry prompt now, since the run is stopping.
        # print(f"DEBUG ssh batch: early stop with {len(failed)} failure(s) to record")
        for target, exc in failed:
            on_fail(target, exc)
        raise
    for target, exc in failed:
        label = target.label() if hasattr(target, "label") else str(target)
        msg = str(exc).lower()
        sshish = "(auth)" in msg and "(keyonly)" not in msg
        if (
            sshish
            and _auth_retry_allowed()
            and threading.current_thread() is threading.main_thread()
        ):
            new_pw = prompt_retry_ssh_password(label)
            if new_pw:
                target.ssh_password_override = new_pw
                try:
                    worker(target)
                    continue
                except Exception as exc2:
                    on_fail(target, exc2)
                    continue
        on_fail(target, exc)
