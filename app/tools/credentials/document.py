"""credentials.json for menu C: open, legacy renames and the single-Controller move.

The dated backup and the owner-only atomic write are shared with menu 4 and
live in core/credfile.py.
"""
import hashlib
import json
import os
from typing import Any, Dict, List, Optional, Tuple

from core.utils import read_credentials_text
from tools.credentials.rules import FIELD_KEYS, LEGACY_NAMES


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


