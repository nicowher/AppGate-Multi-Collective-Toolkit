"""credentials.json on disk for every tool that writes it: the dated owner-only backup and the atomic owner-only write.

Menu C (saving edits) and menu 4 (recording the new cz password) both write
credentials.json. The writer used to live in menu C's private package and
menu 4 reached into it, so a change to menu C's save path could silently
change or break the only record of a new appliance password. It lives in
core/ now and both tools call it. Reading and editing the document (legacy
renames, review) stay in tools/credentials/document.py.
"""
import json
import os
import re
import time
from typing import Any, Dict, List, Optional

from config import CREDENTIALS_BACKUP_DIR, CREDENTIALS_BACKUP_KEEP
from core.fileperm import require_private_file, restrict_to_owner
from core.utils import REPO_ROOT

# Where dated copies of the old credentials.json go. Read at call time by
# backup_file, so a test or a caller can point it elsewhere.
BACKUP_FOLDER = os.path.join(REPO_ROOT, CREDENTIALS_BACKUP_DIR)

_BACKUP_RE = re.compile(r"^credentials-(\d{4}-\d{2}-\d{2}_\d{4})(?:_(\d+))?\.json$")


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


def backup_file(path: str, folder: Optional[str] = None, keep: int = CREDENTIALS_BACKUP_KEEP) -> str:
    """Copy path into folder as an owner-only backup named by its last change, then trim to keep. Returns the backup path.

    A copy, not a move: if the new file then fails to write, credentials.json
    is still in place. The copy keeps the original timestamps so the name and
    the file date agree. folder defaults to BACKUP_FOLDER, keep to
    CREDENTIALS_BACKUP_KEEP.
    """
    folder = folder or BACKUP_FOLDER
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
