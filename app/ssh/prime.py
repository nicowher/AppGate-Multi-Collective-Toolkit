"""Before parallel SSH work: find each box's SSH address and settle its host key, on the main thread.

Split out of ssh/client.py. Host keys are read in parallel with no password;
a new or changed key is asked about here (a worker thread must never prompt),
and the address that answered is pinned for the session.
"""
import sys
from typing import Optional

from config import DEBUG, SSH_PORT
from core.batch import stop_pool_early
from core.inventory import STATUS_FAILED

from .client import (
    _addr_is_ip,
    _cnsa_key_problem,
    _host_resolves,
    _read_remote_host_key,
    _resolved_list,
    paramiko,
)
from .hostkeys import (
    _any_stored_key,
    _attach_existing_known_hosts,
    _box_key,
    _host_key_fingerprint,
    _save_host_key,
    _stored_host_key,
    install_oob_host_keys,
)


def _session_pin_ok(target) -> bool:
    """True when this box's address from earlier this session still has a saved key, so no probe is needed."""
    pinned = target.session_ssh_host()
    return bool(pinned) and _any_stored_key(pinned) is not None


def _probe_box(target) -> dict:
    """Network part of the address search: read host keys in address order, no login, no prompt.

    Safe in a worker thread: it prints nothing and changes nothing on the
    target. It stops at the first address that shows a key, or at a CNSA
    refusal (every NIC runs the same sshd), so a box costs the same connections
    as before: one for a good admin address. The console lines are returned and
    printed later, in box order, by the main thread.
    """
    out = {"host": "", "key": None, "cnsa": "", "kind": "", "missed": [], "lines": []}
    for host in target.ssh_endpoints():
        if DEBUG and not _addr_is_ip(host):
            found = _resolved_list(host)
            out["lines"].append(f"      DEBUG dns {host} -> {', '.join(found) or 'no answer'}")
        if not _host_resolves(host):
            out["missed"].append(f"{host} (no DNS)")
            continue
        # print(f"DEBUG find_addr: {target.label()} probe {host}")
        key, cnsa_reason, kind = _read_remote_host_key(host)
        if key is None and cnsa_reason:
            out.update(host=host, cnsa=cnsa_reason, kind=kind)
            return out
        if key is None:
            kind = kind or "no answer"
            out["missed"].append(f"{host} ({kind})")
            out["lines"].append(f"      {target.label()}: {host} port {SSH_PORT}: {kind}; trying next")
            continue
        out.update(host=host, key=key)
        return out
    return out


def _find_ssh_address(target, probe: Optional[dict] = None) -> bool:
    """Main thread. Pick this box's SSH address without sending a password.

    1. An address found earlier in this toolkit session is reused with no probe.
    2. Otherwise the host keys are read in address order (_probe_box, no login);
       prime_target_host_keys does that for all boxes in parallel and passes the
       result in. No DNS, a timeout, or a refused port moves to the next address.
    3. The first address that answers decides. A key that matches the one saved
       for this box pins it. An unknown or changed key is shown once: yes saves
       it and pins the address, no skips the box.
    The worker then logs in once on the pinned address. A separate test login
    here used to double the SSH connections per box and trip SSHBRUTE.
    """
    from config import YES_ANSWERS

    if _session_pin_ok(target):
        pinned = target.session_ssh_host()
        target.pin_ssh_host(pinned)
        print(f"      {target.label()}: using {pinned} (found earlier this session)", file=sys.stderr)
        return True
    if probe is None:
        probe = _probe_box(target)
    for line in probe["lines"]:
        print(line, file=sys.stderr)
    names = target.ssh_endpoints()
    missed = probe["missed"]
    host, key = probe["host"], probe["key"]
    if host and key is None and probe["cnsa"]:
        target.status = STATUS_FAILED
        target.error = f"{host}: {probe['cnsa']}"
        target.code = "E18"
        target.detail = f"host key read on {host}:{SSH_PORT}: {probe['kind'] or 'failed'}"
        print(f"      {target.label()}: {target.code} {target.error}", file=sys.stderr)
        return False
    if host and key is not None:
        problem = _cnsa_key_problem(key)
        if problem:
            target.status = STATUS_FAILED
            target.error = f"{host}: {problem} (CNSA_STRICT is on)"
            target.code = "E18"
            target.detail = f"host key on {host}: {key.get_name()}"
            print(f"      {target.label()}: {target.code} {target.error}", file=sys.stderr)
            return False
        stored = _stored_host_key(host, key)
        if stored is not None and stored == key:
            target.pin_ssh_host(host)
            print(f"      {target.label()}: using {host} (stored host key)", file=sys.stderr)
            return True
        if _any_stored_key(host) is None and _box_key([n for n in names if n != host]) == key:
            # Same box under another name. That name's key was already approved.
            _save_host_key(host, key)
            target.pin_ssh_host(host)
            print(f"      {target.label()}: using {host} (same host key as this box's other name)", file=sys.stderr)
            return True
        if not sys.stdin.isatty():
            target.status = STATUS_FAILED
            target.error = "SSH host key prompt needs a terminal"
            target.code = "E07"
            target.detail = f"{host}: " + "SSH host key prompt needs a terminal"
            return False
        changed = _any_stored_key(host) is not None
        print(
            f"      {target.label()}: {'changed' if changed else 'unknown'} SSH host key for {host}",
            file=sys.stderr,
        )
        print(f"      {key.get_name()} {_host_key_fingerprint(key)}", file=sys.stderr)
        verb = "Replace the stored key" if changed else "Store this key and continue"
        ans = input(f"      {verb}? [y/N]: ").strip().lower()
        if ans not in YES_ANSWERS:
            target.status = STATUS_FAILED
            target.error = "SSH host key was not stored"
            target.code = "E07"
            target.detail = f"{host}: " + "SSH host key was not stored"
            return False
        _save_host_key(host, key)
        target.pin_ssh_host(host)
        return True
    target.status = STATUS_FAILED
    target.error = "No SSH address answered: " + (", ".join(missed) or "no address")
    target.code = "E07"
    # The report's detail keeps the per-address reasons even when a caller rewrites error.
    target.detail = f"port {SSH_PORT}: " + (", ".join(missed) or "no address")
    print(f"      {target.label()}: {target.code} {target.error}", file=sys.stderr)
    if missed and all("timed out" in m for m in missed):
        print(
            f"      {target.label()}: every address timed out; check SSHBRUTE or a firewall from the appliance console.",
            file=sys.stderr,
        )
    return False


def iter_primed_targets(targets, collectives):
    """Yield each appliance as soon as its SSH address and host key are settled, before any password.

    Host keys are read for all boxes in parallel (SSH_CONCURRENCY at a time, no
    login, addresses in order within a box). Each box is decided on the main
    thread as soon as its own read finishes, so a reachable box can start its
    SSH work while an unreachable box is still timing out (before, every box
    waited for the slowest search). Host-key prompts stay on the main thread;
    workers must not ask. Boxes are decided in the order their reads finish.
    A box that fails (missing username, no answering address, key refused) is
    marked failed and not yielded.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed

    import config as _config
    from core.prompts import collective_for_target

    install_oob_host_keys(collectives)
    _attach_existing_known_hosts()
    # print(f"DEBUG prime_keys: n={len(targets)}")
    print(
        "      SSH: finding each appliance's address and checking host keys before parallel work starts.",
        file=sys.stderr,
    )
    ready = []
    for target in targets:
        try:
            col = collective_for_target(target, collectives)
            if not (col.get("ssh_username") or "").strip():
                raise KeyError("ssh_username")
        except (KeyError, ValueError, RuntimeError) as exc:
            target.status = STATUS_FAILED
            target.error = f"missing SSH setting {exc}"
            target.code = "E21"
            target.detail = target.error
            print(f"      {target.label()}: {target.code} {target.error}", file=sys.stderr)
            continue
        ready.append(target)

    def _decide(target, probe=None, exc=None) -> bool:
        """Main thread: settle one box from its read (or reuse its session address)."""
        print(f"      {target.label()}: checking SSH address and host key", file=sys.stderr)
        try:
            if exc is not None:
                raise exc
            return bool(_find_ssh_address(target, probe))
        except (OSError, paramiko.SSHException, ValueError) as err:
            target.status = STATUS_FAILED
            target.error = str(err)
            target.detail = f"address search: {type(err).__name__}: {err}"
            target.code = "E07"
            print(f"      {target.label()}: {err}", file=sys.stderr)
            return False

    # Boxes with an address from earlier this session need no read: first out.
    to_probe = []
    for target in ready:
        if _session_pin_ok(target):
            if _decide(target):
                yield target
        else:
            to_probe.append(target)
    if not to_probe:
        return
    width = max(1, min(int(getattr(_config, "SSH_CONCURRENCY", 5) or 1), len(to_probe)))
    pool = ThreadPoolExecutor(max_workers=width, thread_name_prefix="ssh-probe")
    finished = False
    futures = {}
    try:
        futures.update({pool.submit(_probe_box, t): t for t in to_probe})
        for future in as_completed(futures):
            target = futures[future]
            try:
                probe, err = future.result(), None
            except (OSError, paramiko.SSHException, ValueError) as exc:
                probe, err = None, exc
            if _decide(target, probe, err):
                yield target
        finished = True
    finally:
        # After Ctrl+C (or a caller that stops early) do not wait for the reads
        # still running: each has its own timeout and sends no password.
        # print(f"DEBUG prime_keys: finished={finished}")
        if finished:
            pool.shutdown(wait=True)
        else:
            stop_pool_early(pool, futures, wait_running=False)


def prime_target_host_keys(targets, collectives) -> None:
    """Settle every box's SSH address and host key, for a caller that is not a parallel SSH batch.

    Menu 5 uses this before its PUTs. Parallel SSH steps pass
    iter_primed_targets straight to run_ssh_batch instead, so reachable boxes
    start work early. Callers must skip boxes left failed.
    """
    for _target in iter_primed_targets(targets, collectives):
        pass

