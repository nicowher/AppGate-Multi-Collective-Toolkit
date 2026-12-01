"""credentials.json on disk for menu C: open, legacy renames, dated backups, and the owner-only atomic write."""
import hashlib
import json
import os
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from core.fileperm import require_private_file, restrict_to_owner
from core.utils import read_credentials_text
from tools.credentials.rules import FIELD_KEYS, LEGACY_NAMES


_BACKUP_RE = re.compile(r"^credentials-(\d{4}-\d{2}-\d{2}_\d{4})(?:_(\d+))?\.json$")


class EditorError(RuntimeError):
    """credentials.json cannot be opened or saved by menu C (E24). The message names the reason, never a value."""


def file_digest(path: str) -> Optional[str]:
    """SHA-256 of the file bytes, or None when it does not exist. Used to spot an edit made elsewhere while menu C was open."""
    if not os.path.isfile(path):
        return None
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def blank_document() -> Dict[str, Any]:
    """Starting point when there is no credentials.json: every field empty, no servers, no Controllers."""
    doc: Dict[str, Any] = {key: "" for key in FIELD_KEYS}
    doc["ntp_servers"] = []
    doc["allowed_sources"] = {}
    doc["collectives"] = []
    return doc


def load_document(path: str) -> Tuple[Dict[str, Any], Optional[str]]:
    """Read credentials.json for editing: (document, digest). A missing file gives a blank document.

    A file that cannot be decoded or is not one JSON object raises EditorError:
    the editor must not overwrite a file it could not read, because the operator
    would lose whatever was in it. Unknown keys are kept as they are.
    """
    digest = file_digest(path)
    if digest is None:
        return blank_document(), None
    try:
        data = json.loads(read_credentials_text(path))
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        reason = "nested too deeply" if isinstance(exc, RecursionError) else str(exc)[:200]
        raise EditorError(f"Could not read {path}: {reason}") from None
    if not isinstance(data, dict):
        raise EditorError(f"{path} is a JSON {type(data).__name__}, not an object")
    if not isinstance(data.get("collectives", []), list):
        raise EditorError(f"{path}: collectives must be a list")
    return data, digest


def rename_legacy(doc: Dict[str, Any]) -> List[str]:
    """admin_username/admin_password -> api_* at the top level and in every collective. Returns where it happened.

    The loader reads both names; keeping both in one file meant two places to
    change one password. An api_* value already set wins and the old key is dropped.
    """
    done: List[str] = []
    buckets: List[Tuple[str, Dict[str, Any]]] = [("global", doc)]
    for i, col in enumerate(doc.get("collectives") or [], 1):
        if isinstance(col, dict):
            buckets.append((f"collective {i}", col))
    for where, bucket in buckets:
        for old, new in LEGACY_NAMES:
            if old not in bucket:
                continue
            value = bucket.pop(old)
            if not isinstance(value, str):
                # Not text, so it cannot be a user name or password; say it was dropped.
                done.append(f"{where}: {old} dropped (not text)")
                continue
            if not str(bucket.get(new) or "").strip():
                bucket[new] = value
            done.append(f"{where}: {old} -> {new}")
    return done


def move_single_controller(doc: Dict[str, Any]) -> List[str]:
    """Old layout (fqdn/agip at the top level, no collectives list) -> collectives[0]. Returns what moved.

    The tools still read that layout as collective 1. Moving it keeps the same
    meaning (every other top-level value stays global, which is what that one
    collective used) and lets the editor show and edit it like any other
    collective. Without the move, adding a collective made the tools ignore
    the top-level Controller.
    """
    cols = doc.get("collectives")
    fqdn = doc.get("fqdn") or doc.get("hostname")
    if (isinstance(cols, list) and cols) or not isinstance(fqdn, str) or not fqdn.strip():
        return []
    row: Dict[str, Any] = {"fqdn": fqdn.strip()}
    agip = doc.get("agip")
    if isinstance(agip, str) and agip.strip():
        row["agip"] = agip.strip()
    for key in ("fqdn", "hostname", "agip"):
        doc.pop(key, None)
    doc["collectives"] = [row]
    return [f"top-level Controller {fqdn.strip()} -> collective 1"]


def backup_name(mtime: float, existing: set) -> str:
    """credentials-YYYY-MM-DD_HHMM.json from the old file's last change (local time); _2, _3 on a clash."""
    base = time.strftime("credentials-%Y-%m-%d_%H%M", time.localtime(mtime))
    name = f"{base}.json"
    n = 2
    while name in existing:
        name = f"{base}_{n}.json"
        n += 1
    return name


def rotate_backups(folder: str, keep: int) -> List[str]:
    """Delete the oldest backups beyond keep. Only files with the backup name pattern are touched. Returns the names removed."""
    found = []
    for name in os.listdir(folder):
        m = _BACKUP_RE.match(name)
        if m:
            found.append(((m.group(1), int(m.group(2) or 1)), name))
    found.sort()
    removed = []
    for _key, name in found[: max(0, len(found) - max(1, keep))]:
        os.remove(os.path.join(folder, name))
        removed.append(name)
    return removed


def backup_file(path: str, folder: str, keep: int) -> str:
    """Copy path into folder as an owner-only backup named by its last change, then trim to keep. Returns the backup path.

    A copy, not a move: if the new file then fails to write, credentials.json
    is still in place. The copy keeps the original timestamps so the name and
    the file date agree.
    """
    os.makedirs(folder, exist_ok=True)
    restrict_to_owner(folder, directory=True)
    stat = os.stat(path)
    dest = os.path.join(folder, backup_name(stat.st_mtime, set(os.listdir(folder))))
    with open(path, "rb") as fh:
        raw = fh.read()
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, raw)
    finally:
        os.close(fd)
    os.utime(dest, (stat.st_atime, stat.st_mtime))
    restrict_to_owner(dest)
    rotate_backups(folder, keep)
    # print(f"DEBUG creds editor: backup {os.path.basename(dest)}")
    return dest


def write_document(path: str, doc: Dict[str, Any]) -> None:
    """Write doc to path atomically and owner-only.

    The text goes to a temporary file beside path, which is made owner-only
    and checked with the same rule the tools apply at load (require_private_file)
    before it replaces path. A failure removes the temporary file and leaves
    the old credentials.json untouched.
    """
    text = json.dumps(doc, indent=4, ensure_ascii=False) + "\n"
    tmp = f"{path}.tmp-{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        try:
            os.write(fd, text.encode("utf-8"))
        finally:
            os.close(fd)
        restrict_to_owner(tmp)
        require_private_file(tmp)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise

