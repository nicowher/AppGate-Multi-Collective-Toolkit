"""The toolkit's SSH host-key store: certs/known_hosts, keys from credentials.json, lookups and saves.

Split out of ssh/client.py. Every check of "is this the key we accepted for
this box" goes through here, so the store's rules (no wildcards, one writer at
a time, owner-only file) sit in one module.
"""
import base64
import hashlib
import os
import sys
import tempfile
import threading
from pathlib import Path
from typing import Sequence

from config import SSH_KNOWN_HOSTS, SSH_KNOWN_HOSTS_MODE


_oob_known_hosts = ""


def _attach_existing_known_hosts() -> None:
    """A key accepted on a previous run lives in certs/known_hosts. Load it before the strict check."""
    global _oob_known_hosts
    if _oob_known_hosts:
        return
    if SSH_KNOWN_HOSTS.strip():
        _oob_known_hosts = _store_path()
        return
    path = _store_path()
    if os.path.isfile(path) and os.path.getsize(path) > 0:
        _oob_known_hosts = path


def _store_path() -> str:
    """Where the toolkit host-key store lives: SSH_KNOWN_HOSTS, else known_hosts in the CA folder (certs/).

    The one place that works this out, so every reader, writer and the
    permission check use the same file. It is in CA_DIRNAME, beside the CA
    files, so moving that folder moves every trust file together. Nothing is
    created and the store is not marked in use (see _ensure_known_hosts_path).
    """
    path = SSH_KNOWN_HOSTS.strip()
    if path:
        return os.path.expanduser(path)
    from config import CA_DIRNAME
    from core.utils import REPO_ROOT

    return os.path.join(REPO_ROOT, CA_DIRNAME, "known_hosts")


def _inside_toolkit(path: str) -> bool:
    """True when path is under the toolkit folder, where the toolkit may change permissions."""
    from core.utils import REPO_ROOT

    root = os.path.normcase(os.path.realpath(REPO_ROOT))
    here = os.path.normcase(os.path.realpath(path))
    return here == root or here.startswith(root + os.sep)


def require_private_host_key_store() -> None:
    """Before any host key is read: nobody but this user may write the store or its folder.

    A key in this file is trusted without a question, so another local user who
    can write it (or replace it through its folder) could plant a key and catch
    the SSH password. Same rule as the Controller CA files, but a loose store is
    tightened once and the run continues (the operator's choice); a WARNING
    says so, because keys already in it may have been added by someone else.
    Stops with E28 when it cannot be made private. The default certs/ folder is
    created private. A store outside the toolkit folder (SSH_KNOWN_HOSTS
    pointing at, say, ~/.ssh) is only checked, never changed: other tools may
    rely on that folder's permissions, so an open one stops with E28 naming it.
    """
    from core.fileperm import FilePermError, check_private, ensure_private_dir, keep_private
    from core.utils import HaltError, display_path, print_error

    path = _store_path()
    parent = os.path.dirname(path) or "."
    tightened = []
    try:
        if not _inside_toolkit(path):
            if os.path.isdir(parent):
                check_private(parent, directory=True, readers=False)
            if os.path.isfile(path):
                check_private(path, readers=False)
        else:
            if ensure_private_dir(parent, readers=False):
                tightened.append(parent)
            if os.path.isfile(path) and keep_private(path, readers=False):
                tightened.append(path)
    except (OSError, FilePermError) as exc:
        print_error("E28", f"The SSH host-key store cannot be made private: {exc}")
        raise HaltError(str(exc), code="E28") from exc
    # print(f"DEBUG known_hosts: store={path!r} tightened={tightened}")
    if tightened:
        names = ", ".join(display_path(p) for p in tightened)
        # The folder also holds the Controller CA files: a file planted there
        # while it was open would be trusted for the API, so name them too.
        also = (" and the Controller CA files in that folder" if parent in tightened else "")
        print(f"WARNING: {names} could be changed by other users; now restricted to you. "
              f"Check the keys in {display_path(path)}{also} before trusting them: "
              "one may have been added by someone else.",
              file=sys.stderr)
        _confirm_stored_keys(path)


# Most stored keys listed before the "Continue with these keys?" question.
_KEY_LIST_CAP = 50


def _stored_key_lines(path: str) -> list:
    """"host  type  SHA256:..." for each key in the store, so the operator can compare them before they are used."""
    if not os.path.isfile(path):
        return []
    from paramiko.hostkeys import HostKeys

    from core.utils import clean_for_terminal

    known = HostKeys()
    known.load(path)
    lines = []
    for host in known.keys():
        for key_type, key in known.lookup(host).items():
            # The file may have been changed by someone else (that is why it is
            # listed), so its text is cleaned: an escape code in a host name
            # could otherwise erase or rewrite a line and hide a planted key.
            lines.append(clean_for_terminal(f"{host}  {key_type}  {_host_key_fingerprint(key)}"))
    return lines


def _confirm_stored_keys(path: str) -> None:
    """After the store had to be tightened: list its keys and ask before any is used (default no).

    The WARNING alone came too late: the same run trusted the stored keys a
    moment later, so the operator had no point at which to check them. The
    question is on the main thread before any host key is read; No (or Enter)
    stops the run with E28 and nothing is contacted.
    """
    from core.utils import HaltError, display_path, print_error, prompt_yes

    try:
        lines = _stored_key_lines(path)
    except Exception as exc:  # noqa: BLE001 - an unreadable store is refused below, not trusted
        lines = []
        print(f"      Could not list the keys in {display_path(path)}: {exc}", file=sys.stderr)
    # print(f"DEBUG known_hosts: confirm {len(lines)} stored key(s) after tightening")
    if lines:
        print(f"      Stored host keys in {display_path(path)} (compare with each box's own fingerprint):",
              file=sys.stderr)
        for line in lines[:_KEY_LIST_CAP]:
            print(f"        {line}", file=sys.stderr)
        if len(lines) > _KEY_LIST_CAP:
            print(f"        ... and {len(lines) - _KEY_LIST_CAP} more", file=sys.stderr)
    if not prompt_yes("      Continue with these stored keys? [y/N]: "):
        print_error("E28", "Stopped: the stored SSH host keys were not confirmed. Nothing was contacted.",
                    f"Remove any line you do not recognize from {display_path(path)}, then run again.")
        raise HaltError("stored host keys not confirmed", code="E28")


def host_key_store_provisioned() -> bool:
    """True when an out-of-band known_hosts file or ssh_host_keys was supplied."""
    return bool(SSH_KNOWN_HOSTS.strip() or _oob_known_hosts)


def _known_hosts_path() -> str:
    """The toolkit store set by install_oob_host_keys, else SSH_KNOWN_HOSTS or the user file."""
    if _oob_known_hosts:
        return _oob_known_hosts
    path = SSH_KNOWN_HOSTS.strip() or str(Path.home() / ".ssh" / "known_hosts")
    return os.path.expanduser(path)


def _checked_host_key_line(line: str) -> str:
    """A wildcard or negation in known_hosts would trust more than the pinned box."""
    from paramiko.hostkeys import HostKeyEntry

    text = (line or "").strip()
    entry = HostKeyEntry.from_line(text)
    if entry is None:
        raise ValueError("ssh_host_keys line is not a known_hosts entry")
    names = getattr(entry, "hostnames", None) or []
    for name in names:
        if "*" in name or "?" in name or str(name).startswith("!"):
            raise ValueError(f"Refusing wildcard or negated host key pattern: {name}")
    return text


def install_oob_host_keys(collectives) -> None:
    """Load appliance host keys from credentials. Not from the Controller API."""
    global _oob_known_hosts
    lines = []
    for col in collectives or []:
        raw = col.get("ssh_host_keys")
        if raw is None:
            raw = col.get("ssh_host_key")
        if isinstance(raw, str) and raw.strip():
            lines.append(raw.strip())
        elif isinstance(raw, list):
            lines.extend(str(item).strip() for item in raw if str(item).strip())
    if not lines and not SSH_KNOWN_HOSTS.strip():
        return
    path = _store_path()
    _oob_known_hosts = path
    parent = os.path.dirname(path)
    if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass
    existing = ""
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            existing = fh.read()
    accepted = [_checked_host_key_line(line) for line in lines]
    with open(path, "a", encoding="utf-8") as fh:
        for line in accepted:
            if line not in existing:
                fh.write(line + "\n")
                existing += line + "\n"
    try:
        os.chmod(path, SSH_KNOWN_HOSTS_MODE)
    except OSError as exc:
        raise ValueError(f"Could not restrict {path}: {exc}") from exc


def _host_key_fingerprint(key) -> str:
    """SHA256 fingerprint only. The raw key is not shown."""
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def _ensure_known_hosts_path() -> str:
    """Toolkit store, not the user known_hosts file. An empty SSH_KNOWN_HOSTS must not trust that file."""
    global _oob_known_hosts
    path = _store_path()
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    _oob_known_hosts = path
    return path


# One parsed copy of the toolkit known_hosts file: (path, mtime_ns, size, HostKeys).
_known_cache = None


_KNOWN_CACHE_LOCK = threading.Lock()


def _load_known():
    """The parsed toolkit known_hosts, or None when the file does not exist.

    The address search asks several questions per box (any key for this name,
    the key of this type, any key under the box's other names), and each used to
    read and parse the whole file again. The parsed copy is reused until the
    file's mtime or size changes or _save_host_key drops it, so an edit made
    outside the toolkit is still picked up. Callers only read the object.
    """
    global _known_cache
    path = _ensure_known_hosts_path()
    try:
        st = os.stat(path)
    except OSError:
        return None
    with _KNOWN_CACHE_LOCK:
        cached = _known_cache
        if cached and cached[0] == path and cached[1] == st.st_mtime_ns and cached[2] == st.st_size:
            return cached[3]
        from paramiko.hostkeys import HostKeys

        known = HostKeys()
        known.load(path)
        # print(f"DEBUG known_hosts: parsed {path} entries={len(known)}")
        _known_cache = (path, st.st_mtime_ns, st.st_size, known)
        return known


def _drop_known_cache() -> None:
    """Forget the parsed copy, so the next lookup sees a key just saved."""
    global _known_cache
    with _KNOWN_CACHE_LOCK:
        _known_cache = None


def _any_stored_key(host: str):
    """A previous yes is enough. A timed-out probe must not throw that pin away."""
    known = _load_known()
    if known is None:
        return None
    entry = known.lookup(host)
    if not entry:
        return None
    for key in entry.values():
        return key
    return None


def _stored_host_key(host: str, key):
    """The saved key of the same type as the one the server showed, or None."""
    known = _load_known()
    if known is None:
        return None
    entry = known.lookup(host)
    if not entry:
        return None
    return entry.get(key.get_name())


# One writer at a time for the toolkit known_hosts file (see _save_host_key).
_KNOWN_HOSTS_LOCK = threading.Lock()


def _save_host_key(host: str, key) -> None:
    """Append one accepted key. A wildcard name is already refused by the line check.

    The address search saves on the main thread, and a fallback address saves from
    SSH worker threads. The lock keeps two saves from losing each other's key. The
    new file is written beside the old one and swapped in with os.replace, so a
    reader in another thread sees the old file or the new one, never half of it.
    """
    # print(f"DEBUG known_hosts: save host={host!r} type={key.get_name()} thread={threading.current_thread().name}")
    from paramiko.hostkeys import HostKeys

    path = _ensure_known_hosts_path()
    with _KNOWN_HOSTS_LOCK:
        known = HostKeys()
        if os.path.isfile(path):
            known.load(path)
        known.add(host, key.get_name(), key)
        fd, tmp = tempfile.mkstemp(prefix=".known_hosts.", dir=os.path.dirname(path) or ".")
        os.close(fd)
        try:
            known.save(tmp)
            try:
                os.chmod(tmp, SSH_KNOWN_HOSTS_MODE)
            except OSError:
                pass
            os.replace(tmp, path)
            _drop_known_cache()
        except BaseException:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise


def _box_key(names: Sequence[str]):
    """The key already approved for this appliance under any of its names, or None."""
    for name in names:
        key = _any_stored_key(name)
        if key is not None:
            return key
    return None

