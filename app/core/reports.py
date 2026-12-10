"""Run reports, backups of replaced settings, and the redaction both rely on.

Split out of core/utils.py: everything written to reports/ goes through here, so
the secret-redaction rules sit next to the writers that need them.
"""
import json
import os
import re
import shutil
import sys
from typing import Any, Dict

from config import DEBUG, REPORT_FILE_MODE, REPORT_KEEP, REPORTS_DIRNAME, WRITE_RUN_REPORT
from core.fileperm import FilePermError, ensure_private_dir
from core.utils import HaltError, REPO_ROOT, display_path, print_error


def _utc_stamp() -> str:
    """Microseconds stop two runs in the same second from sharing a filename."""
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")


def _write_private(path: str, text: str) -> None:
    """Create the file at mode 600 in one call. A later chmod races a local reader."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, REPORT_FILE_MODE)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)


def write_json_report(prefix: str, payload: Dict[str, Any]) -> None:
    """Write reports/<prefix>-<utc>.json (mode 600). Console dump only if DEBUG.

    Callers must omit passwords, tokens, and Kul hex. This function dumps payload as-is.
    """
    import config as _config

    if _config.insecure_api_enabled() and isinstance(payload, dict):
        # A run made without checking the Controller certificate says so in its record.
        payload = {**payload, "insecure_api": True}
    if getattr(_config, "API_TRUST_SYSTEM_STORE", False) and isinstance(payload, dict):
        # A run that trusted the system store (not only the pinned CA) says so too.
        payload = {**payload, "api_trust_system_store": True}
    text = json.dumps(payload, indent=2)
    if DEBUG:
        print("\n----- BEGIN RUN REPORT -----", file=sys.stderr)
        print(text, file=sys.stderr)
        print("----- END RUN REPORT -----", file=sys.stderr)
    if not WRITE_RUN_REPORT:
        return
    reports_dir = os.path.join(REPO_ROOT, REPORTS_DIRNAME)
    try:
        # Private folder first: on Windows the report file takes its ACL from it.
        ensure_private_dir(reports_dir)
        path = os.path.join(reports_dir, f"{prefix}-{_utc_stamp()}.json")
        _write_private(path, text + "\n")
        print(f"      Report written: {display_path(path)}", file=sys.stderr)
        _prune_reports(reports_dir, prefix)
    except (OSError, FilePermError) as exc:
        print_error("E23", f"Could not write report file: {exc}")


_REDACT_KEY_SUBSTR = (
    "password",
    "token",
    "secret",
    "p12",
    "passphrase",
    "community",
    "privatekey",
    "authkey",
    "privkey",
)


# Any key whose name contains one of these words is a secret (authPassphrase,
# newPassword, sshPrivateKey). Over-hiding a field such as keyType in an error
# body is the safer mistake.
_SECRET_WORD = re.compile(
    r"password|passwd|token|secret|passphrase|community|key|snmpd\.conf", re.I
)


# A quoted key, a colon, and a quoted string value. The key is a plain run of
# non-quote characters and the word check runs on it separately, so the match
# time stays linear even for a long or unclosed key (a pattern with the words
# inside the key class backtracked for minutes on a crafted body).
_QUOTED_PAIR = re.compile(r'("([^"\\\n]{0,200})"\s*:\s*")((?:[^"\\]|\\.)*)"')


_QUOTED_PAIR_SQ = re.compile(r"('([^'\\\n]{0,200})'\s*:\s*')((?:[^'\\]|\\.)*)'")


_LOCALIZED_KEY = re.compile(r"(-l\s*0x)[0-9a-f]+", re.I)


_REDACT_KEYS = frozenset(
    {"snmpd.conf", "key", "httpsP12", "awsSecret", "p12", "password", "token"}
)


_replaced_run_dir = ""


def redact_preview(text: str, limit: int = 300) -> str:
    """Cap an error body and hide echoed secrets. Controllers sometimes repeat the POST.

    Redact first, then cut. Cutting first can split a value so the pattern no
    longer matches and the start of the secret is printed.

    A key is hidden when its name contains a secret word (password, token,
    secret, passphrase, community, key, snmpd.conf), in double or single quotes.
    A localized key is hidden after -l with any case and optional space. A
    secret that is not a quoted string value (a bare number) is not matched.
    """
    def _hide(match, quote):
        """Replace the value only when the key names a secret, so other fields stay readable in the preview."""
        if _SECRET_WORD.search(match.group(2)):
            return match.group(1) + "<redacted>" + quote
        return match.group(0)

    hidden = _QUOTED_PAIR.sub(lambda m: _hide(m, '"'), text or "")
    hidden = _QUOTED_PAIR_SQ.sub(lambda m: _hide(m, "'"), hidden)
    hidden = _LOCALIZED_KEY.sub(r"\1<redacted>", hidden)
    # print(f"DEBUG redact: in={len(text or '')} out={len(hidden)} limit={limit}")
    return hidden[:limit]


def redact_for_backup(obj: Any) -> Any:
    """Drop secrets from an appliance GET before writing reports/replaced/."""
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for key, value in obj.items():
            kl = str(key).lower()
            if key in _REDACT_KEYS or any(s in kl for s in _REDACT_KEY_SUBSTR):
                out[key] = f"<redacted:{key}>"
            else:
                out[key] = redact_for_backup(value)
        return out
    if isinstance(obj, list):
        return [redact_for_backup(x) for x in obj]
    return obj


# A report or pre-change folder name ends in the UTC stamp _utc_stamp writes
# (20261202T205710_393375Z), so names of one type sort oldest first.
# Microseconds are optional: older toolkit versions named reports without them,
# and a pattern that required them never pruned those files.
_STAMP_RE = r"\d{8}T\d{6}(?:_\d+)?Z"


def _prune_reports(reports_dir: str, prefix: str) -> None:
    """Keep the newest REPORT_KEEP reports of this type; delete the older ones.

    Reports were never deleted: one lab PC held 256 after a few weeks, all with
    hostnames, addresses and appliance ids. Only files named <prefix>-<stamp>.json
    are touched, so "acas" never matches "acas-harden" reports. 0 keeps all. A
    failed delete is said and skipped; it never stops the run.
    """
    keep = int(REPORT_KEEP or 0)
    if keep <= 0:
        return
    pattern = re.compile(rf"^{re.escape(prefix)}-{_STAMP_RE}\.json$")
    try:
        names = sorted(n for n in os.listdir(reports_dir) if pattern.match(n))
    except OSError:
        return
    for name in names[: max(0, len(names) - keep)]:
        try:
            os.remove(os.path.join(reports_dir, name))
        except OSError as exc:
            print(f"      Could not delete old report {name}: {exc}", file=sys.stderr)
    # print(f"DEBUG reports: {prefix} kept={min(len(names), keep)} removed={max(0, len(names) - keep)}")


def _prune_replaced(folder: str, keep_name: str) -> None:
    """Keep the newest REPORT_KEEP pre-change folders under reports/replaced; never the one this run just made."""
    keep = int(REPORT_KEEP or 0)
    if keep <= 0:
        return
    pattern = re.compile(rf"^{_STAMP_RE}$")
    try:
        names = sorted(n for n in os.listdir(folder)
                       if pattern.match(n) and os.path.isdir(os.path.join(folder, n)))
    except OSError:
        return
    for name in names[: max(0, len(names) - keep)]:
        if name == keep_name:
            continue
        shutil.rmtree(os.path.join(folder, name), ignore_errors=True)


def begin_replaced_run() -> str:
    """One folder per live replace/overwrite run: reports/replaced/<UTC>/.

    The backups hold each box's settings before the change, so reports/ and
    replaced/ are made private before the run folder is created inside them
    (it inherits their ACL on Windows). If they cannot be made private the run
    stops (E23) before any change, instead of writing the backups where other
    users can read them.
    """
    global _replaced_run_dir
    stamp = _utc_stamp()
    run_dir = os.path.join(REPO_ROOT, REPORTS_DIRNAME, "replaced", stamp)
    try:
        ensure_private_dir(os.path.join(REPO_ROOT, REPORTS_DIRNAME))
        ensure_private_dir(os.path.dirname(run_dir))
        ensure_private_dir(run_dir)
    except (OSError, FilePermError) as exc:
        print_error("E23", f"Could not make the backup folder private: {exc}",
                    "Nothing was changed. Fix the permissions on reports/ and run again.")
        raise HaltError(str(exc), code="E23") from exc
    _replaced_run_dir = run_dir
    # One line for the folder instead of one "Backup:" line per box.
    print(f"      Pre-change copies go to {display_path(_replaced_run_dir)}", file=sys.stderr)
    _prune_replaced(os.path.dirname(_replaced_run_dir), keep_name=stamp)
    return _replaced_run_dir


def _pick_paths(body: Dict[str, Any], paths: tuple) -> Dict[str, Any]:
    """Only the given dot paths of an appliance document (plus id, name, version)."""
    # A key may itself contain a dot (snmpd.conf). core.docpath resolves the
    # path the same way the rollback does, so the backup and the restore always
    # agree on which field a path names.
    from core.docpath import doc_path_get, doc_path_keys, doc_path_set

    out: Dict[str, Any] = {k: body[k] for k in ("id", "name", "version") if k in body}
    for path in paths:
        keys = doc_path_keys(body, path)
        if keys is not None:
            doc_path_set(out, keys, doc_path_get(body, path))
    return out


def _snmpd_backup_line(line: str) -> str:
    """One snmpd.conf line safe for disk: createUser keys and community strings hidden (core.snmp_model.redact_line)."""
    from core.snmp_model import redact_line  # core.snmp_model does not import this module; kept local anyway

    return redact_line(line)


def _snmpd_lines_for_backup(redacted: Any, original: Any) -> Any:
    """Put snmpd.conf back into a redacted copy as a list of safe lines.

    redact_for_backup hides the whole snmpd.conf (it holds localized keys), so
    a Replace backup kept none of the lines Replace removed. Line by line, only
    the secret parts are hidden and the rest of the file stays readable.
    """
    if not isinstance(redacted, dict) or not isinstance(original, dict):
        return redacted
    snmp_src = original.get("snmpServer")
    snmp_out = redacted.get("snmpServer")
    if isinstance(snmp_src, dict) and isinstance(snmp_out, dict) and isinstance(snmp_src.get("snmpd.conf"), str):
        lines = [_snmpd_backup_line(ln) for ln in snmp_src["snmpd.conf"].splitlines() if ln.strip()]
        snmp_out.pop("snmpd.conf", None)
        # A key name redact_for_backup does not match, so the lines are not hidden again.
        snmp_out["snmpd_conf_lines (keys and communities hidden)"] = lines
        # print(f"DEBUG backup: snmpd.conf lines={len(lines)}")
    return redacted


def write_replaced_snapshot(kind: str, label: str, body: Dict[str, Any], only: tuple = ()) -> None:
    """Save the pre-change copy (redacted) of what a replace or overwrite is about to change.

    only names the fields this change may touch (the same list the PUT guard
    uses). The file then holds just those fields, not the whole appliance with
    secret-looking keys blanked: a secret under an unexpected field name can no
    longer end up on disk. Rollback uses the in-memory copy, not this file.
    """
    folder = _replaced_run_dir or begin_replaced_run()
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", label)[:80] or "appliance"
    path = os.path.join(folder, f"{kind}-{safe}.json")
    try:
        part = _pick_paths(body, only) if only else body
        # print(f"DEBUG backup: {kind} keys={sorted(part)}")
        payload = json.dumps(_snmpd_lines_for_backup(redact_for_backup(part), part), indent=2) + "\n"
        _write_private(path, payload)
        if DEBUG:
            print(f"      Backup: {display_path(path)}", file=sys.stderr)
    except OSError as exc:
        print_error("E23", f"Could not write replace backup: {exc}")
        # The PUT used to run anyway, so a Replace or Overwrite could change a
        # box with no pre-change copy on disk. Raising here stops that box
        # before its PUT; the caller treats it like a failed PUT.
        raise RuntimeError(
            f"pre-change backup could not be written ({exc}); nothing was changed on this appliance"
        ) from exc
