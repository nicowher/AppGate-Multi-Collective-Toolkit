"""Menu U in a release zip: update the toolkit itself, or roll back.

1) Check for an update   asks GitHub for the latest release (only when chosen;
                         never at start-up), shows the versions and the notes,
                         then downloads the zip for this OS and its signed
                         SHA256SUMS.
2) Update from a zip     for hosts with no internet: the zip, SHA256SUMS and
                         SHA256SUMS.minisig copied in by hand, in one folder.
3) Roll back             switch back to the version the last update replaced.

Either way nothing is unpacked before the signature and the checksum pass
(core.update_verify). The zip is then unpacked into .update/staged/ with
path, size and entry checks, its layout and Python range are checked, and
.update/pending.json is written. The files are swapped at the next start
(core.update_swap), before any bundled package is loaded. A git clone keeps
the old menu U (reinstall the pinned packages); git pull is its update.
"""
import json
import os
import shutil
import ssl
import stat
import sys
import urllib.error
import urllib.request
import zipfile
import zlib
from typing import Any, Dict, Optional, Tuple

from config import (
    UPDATE_GITHUB_REPO,
    UPDATE_HTTP_TIMEOUT,
    UPDATE_MAX_DOWNLOAD_MB,
    UPDATE_MAX_UNPACKED_MB,
    UPDATE_MAX_ZIP_ENTRIES,
)
from core.color import dim, heading, step
from core.fileperm import ensure_private_dir
from core.update_swap import (
    PREVIOUS_DIR,
    REPO_ROOT,
    STAGED_DIR,
    UPDATE_DIR,
    clear_pending,
    read_pending,
    read_version,
    write_pending,
)
from core.update_verify import UpdateVerifyError, verify_release_zip
from core.utils import clean_for_terminal, print_error, prompt_choice, prompt_yes

SUMS_NAME = "SHA256SUMS"
SIG_NAME = "SHA256SUMS.minisig"
# Generic client name for GitHub (it requires one); nothing about the operator or host.
_USER_AGENT = "AppGate-Multi-Collective-Toolkit-updater"
# Release notes are shown before the download; a long body is cut to this many lines.
_NOTES_MAX_LINES = 30
_MB = 1024 * 1024


class UpdateError(Exception):
    """An update step failed; the message says which and why. Nothing was swapped."""


def parse_version(text: str) -> Optional[Tuple[int, ...]]:
    """(2, 3, 0) from "2.3.0" or "v2.3.0"; None for anything else, so an odd tag is never treated as newer."""
    text = (text or "").strip().lstrip("vV")
    parts = text.split(".")
    if not 1 <= len(parts) <= 4 or not all(p.isascii() and p.isdigit() and len(p) <= 6 for p in parts):
        return None
    return tuple(int(p) for p in parts)


def os_asset_suffix() -> str:
    """The release zip for this OS ("-windows.zip" or "-linux.zip"); empty where no release zip is built."""
    if os.name == "nt":
        return "-windows.zip"
    if sys.platform.startswith("linux"):
        return "-linux.zip"
    return ""


def _https_context() -> ssl.SSLContext:
    """TLS for GitHub: the OS certificate store, TLS 1.2 or newer, host name checked.

    The OS store, not a bundled one, so a site that re-signs HTTPS (TLS
    inspection) and has its root in the OS store still works, as it does for
    a browser. A proxy set in HTTPS_PROXY is used by urllib.
    """
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """Follow a redirect only to another https:// address.

    urllib's default handler also follows https -> http, so a GitHub asset
    redirect could be downgraded to plain HTTP. The signature check would
    still catch a changed file, but the updater never fetches over HTTP.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        """Refuse a non-HTTPS target; otherwise redirect as urllib does."""
        if not str(newurl).startswith("https://"):
            raise UpdateError(f"refusing a redirect to a non-HTTPS address: {clean_for_terminal(str(newurl))[:80]}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(url: str):
    """One HTTPS GET with the updater's client name, timeout and TLS context. Only https:// is allowed, redirects included."""
    if not url.startswith("https://"):
        raise UpdateError(f"refusing a non-HTTPS address: {clean_for_terminal(url)[:80]}")
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT, "Accept": "application/json, */*"})
    opener = urllib.request.build_opener(_HttpsOnlyRedirect(), urllib.request.HTTPSHandler(context=_https_context()))
    try:
        return opener.open(req, timeout=UPDATE_HTTP_TIMEOUT)
    except urllib.error.HTTPError as exc:
        raise UpdateError(f"GitHub answered HTTP {exc.code} for {url.split('?')[0][:100]}") from None
    except (urllib.error.URLError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise UpdateError(f"could not reach GitHub ({clean_for_terminal(str(reason))[:160]})") from None


def latest_release() -> Dict[str, Any]:
    """The latest published release: tag, notes and assets (name -> (download URL, size))."""
    with _open(f"https://api.github.com/repos/{UPDATE_GITHUB_REPO}/releases/latest") as resp:
        raw = resp.read(2 * _MB)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise UpdateError("GitHub's release answer was not JSON") from None
    if not isinstance(data, dict):
        raise UpdateError("GitHub's release answer had an unexpected shape")
    assets: Dict[str, Tuple[str, int]] = {}
    for item in data.get("assets") or []:
        if isinstance(item, dict) and isinstance(item.get("name"), str) \
                and isinstance(item.get("browser_download_url"), str):
            size = item.get("size") if isinstance(item.get("size"), int) else 0
            assets[item["name"]] = (item["browser_download_url"], size)
    # print(f"DEBUG update: latest tag={data.get('tag_name')!r} assets={sorted(assets)}")
    return {"tag": str(data.get("tag_name") or ""), "notes": str(data.get("body") or ""), "assets": assets}


def download(url: str, dest: str, max_bytes: int) -> None:
    """Stream one file to dest, stopping at max_bytes. A partial file is removed on any failure."""
    got = 0
    try:
        with _open(url) as resp, open(dest, "wb") as fh:
            while True:
                block = resp.read(256 * 1024)
                if not block:
                    break
                got += len(block)
                if got > max_bytes:
                    raise UpdateError(f"the download is larger than {max_bytes // _MB} MB (UPDATE_MAX_DOWNLOAD_MB)")
                fh.write(block)
    except BaseException:
        try:
            os.remove(dest)
        except OSError:
            pass
        raise


def safe_unpack(zip_path: str, dest: str) -> None:
    """Unpack a release zip into dest with its single top folder removed. Refuses anything unsafe first.

    Checked before any file is written: no absolute path, drive letter, ".."
    or backslash; no symlink; one top folder; at most UPDATE_MAX_ZIP_ENTRIES
    entries and UPDATE_MAX_UNPACKED_MB unpacked. A zip that fails is not
    unpacked at all.
    """
    try:
        zf = zipfile.ZipFile(zip_path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise UpdateError(f"not a readable zip ({exc})") from None
    with zf:
        infos = zf.infolist()
        if len(infos) > UPDATE_MAX_ZIP_ENTRIES:
            raise UpdateError(f"the zip has more than {UPDATE_MAX_ZIP_ENTRIES} entries")
        if sum(i.file_size for i in infos) > UPDATE_MAX_UNPACKED_MB * _MB:
            raise UpdateError(f"the zip unpacks to more than {UPDATE_MAX_UNPACKED_MB} MB")
        tops = set()
        for info in infos:
            name = info.filename
            parts = name.split("/")
            # A ":" anywhere is refused: on Windows it names a drive or an alternate data stream.
            if not name or name.startswith("/") or "\\" in name or ":" in name or ".." in parts:
                raise UpdateError(f"the zip has an unsafe path: {clean_for_terminal(name)[:80]}")
            if stat.S_ISLNK(info.external_attr >> 16):
                raise UpdateError(f"the zip has a symbolic link: {clean_for_terminal(name)[:80]}")
            tops.add(parts[0])
        if len(tops) != 1:
            raise UpdateError("a release zip has one top folder; this one does not")
        top = tops.pop() + "/"
        os.makedirs(dest)
        root = os.path.realpath(dest)
        try:
            _extract_all(zf, infos, top, dest, root)
        except (zipfile.BadZipFile, zlib.error, EOFError) as exc:
            # A damaged entry shows up only while reading it (CRC or inflate error).
            raise UpdateError(f"the zip is damaged ({exc}); download it again") from None


def _extract_all(zf: zipfile.ZipFile, infos, top: str, dest: str, root: str) -> None:
    """Write every entry under dest without its top folder, after safe_unpack's checks passed."""
    for info in infos:
        rel = info.filename[len(top):]
        if not rel:
            continue
        target = os.path.realpath(os.path.join(dest, *rel.split("/")))
        if target != root and not target.startswith(root + os.sep):
            raise UpdateError(f"the zip has a path outside its folder: {clean_for_terminal(rel)[:80]}")
        if info.is_dir():
            os.makedirs(target, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with zf.open(info) as src, open(target, "wb") as out:
            shutil.copyfileobj(src, out, 256 * 1024)
        mode = (info.external_attr >> 16) & 0o777
        if mode and os.name != "nt":
            os.chmod(target, mode & 0o755)


def _staged_python_range(root: str) -> Tuple[Tuple[int, ...], Tuple[int, ...]]:
    """PYTHON_SUPPORTED_MIN/MAX from the staged config.py (read, never imported or run).

    A config.py that does not parse or lacks either value is refused: falling
    back to this version's range let an empty or broken config.py through,
    and the swap would then install a file that stops every start.
    """
    import ast

    try:
        with open(os.path.join(root, "app", "config.py"), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
    except (OSError, SyntaxError, ValueError, UnicodeDecodeError) as exc:
        raise UpdateError(f"the zip's app/config.py cannot be read ({type(exc).__name__})") from None
    found: Dict[str, Tuple[int, ...]] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
                and node.targets[0].id in ("PYTHON_SUPPORTED_MIN", "PYTHON_SUPPORTED_MAX"):
            try:
                found[node.targets[0].id] = tuple(ast.literal_eval(node.value))
            except (ValueError, TypeError, SyntaxError):
                pass
    if "PYTHON_SUPPORTED_MIN" not in found or "PYTHON_SUPPORTED_MAX" not in found:
        raise UpdateError("the zip's app/config.py has no supported Python range; it is not a whole release")
    return found["PYTHON_SUPPORTED_MIN"], found["PYTHON_SUPPORTED_MAX"]


def check_staged(root: str) -> str:
    """The staged tree is a whole toolkit release that runs on this Python. Returns its version.

    Refused: missing main.py, config.py, the release marker or the bundled
    packages; no launcher for this OS; a version that is not a version; a
    Python outside the new release's range (it names the range, so the
    operator knows which Python to install first).
    """
    for rel in (("app", "main.py"), ("app", "config.py"), ("app", "vendor", "RELEASE"), ("app", "vendor", "site")):
        if not os.path.exists(os.path.join(root, *rel)):
            raise UpdateError(f"the zip is not a toolkit release ({'/'.join(rel)} is missing)")
    launcher = "MultiCollectiveToolkit-Windows.bat" if os.name == "nt" else "MultiCollectiveToolkit-Linux.sh"
    if not os.path.isfile(os.path.join(root, launcher)):
        raise UpdateError(f"the zip is not the release for this OS ({launcher} is missing)")
    version = read_version(root)
    if parse_version(version) is None:
        raise UpdateError(f"the zip's version is not a version: {clean_for_terminal(version)[:20]!r}")
    low, high = _staged_python_range(root)
    here = sys.version_info[:3]
    if not (tuple(low) <= here and here[:len(high)] <= tuple(high)):
        want = f"{'.'.join(map(str, low))} to {'.'.join(map(str, high))}"
        raise UpdateError(f"{version} needs Python {want}; this is {'.'.join(map(str, here))}. Install that Python first")
    return version


def stage(zip_path: str, sums: bytes, sig: str, zip_name: str, action_version_ok=None) -> str:
    """Verify, unpack, check and mark one release for the next start. Returns the staged version.

    action_version_ok: called with the staged version before it is marked, so
    the caller can refuse an older or the same version.

    The marker commits the stage: any earlier marker is withdrawn before the
    staged folder is replaced, and the new one is written last (atomically).
    A failure anywhere leaves no marker, so the next start installs nothing,
    which is what the E29 message says. A staged rollback names
    .update/previous/ and is not in the staged folder, so this cannot delete
    the only earlier version.
    """
    verify_release_zip(zip_path, sums, sig, zip_name=zip_name)
    tmp = STAGED_DIR + ".tmp"
    shutil.rmtree(tmp, ignore_errors=True)
    try:
        safe_unpack(zip_path, tmp)
        version = check_staged(tmp)
        if action_version_ok is not None:
            action_version_ok(version)
        # Withdraw any earlier stage first: from here until the new marker is
        # written, the next start installs nothing.
        clear_pending()
        shutil.rmtree(STAGED_DIR, ignore_errors=True)
        # print("DEBUG update: staged tree in place; marker written next")
        os.replace(tmp, STAGED_DIR)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    write_pending("update", version, "staged")
    return version


def _private_update_dir() -> None:
    """Create .update/ for this account only (as certs/ is): it holds trees the next start installs."""
    ensure_private_dir(UPDATE_DIR, readers=False)


def _require_newer(current: str):
    """A check that refuses the same or an older version (roll back is the way back)."""
    def check(version: str) -> None:
        cur, new = parse_version(current), parse_version(version)
        if cur is not None and new is not None and new <= cur:
            raise UpdateError(f"{version} is not newer than this version ({current}); use Roll back to go back")
    return check


def _show_notes(notes: str) -> None:
    """The release notes, cleaned for the terminal (they come from GitHub) and cut to a screenful."""
    lines = clean_for_terminal(notes, keep_newlines=True).splitlines()
    for line in lines[:_NOTES_MAX_LINES]:
        print(f"      {line}")
    if len(lines) > _NOTES_MAX_LINES:
        print(f"      ... ({len(lines) - _NOTES_MAX_LINES} more lines on the release page)")


def check_github(current: str) -> bool:
    """Choice 1: latest GitHub release. True when an update was staged."""
    suffix = os_asset_suffix()
    if not suffix:
        raise UpdateError("there is no release zip for this OS; update by hand")
    print("      Asking GitHub for the latest release...")
    rel = latest_release()
    tag = clean_for_terminal(rel["tag"])[:20]
    if parse_version(tag) is None:
        raise UpdateError(f"the latest release tag is not a version: {tag!r}")
    newest, cur = parse_version(tag), parse_version(current)
    if cur is not None and newest <= cur:
        print(f"      This is the latest version ({current}).")
        return False
    zips = [n for n in rel["assets"] if n.endswith(suffix)]
    if len(zips) != 1 or SUMS_NAME not in rel["assets"] or SIG_NAME not in rel["assets"]:
        raise UpdateError(f"release {tag} has no signed zip for this OS ({SUMS_NAME}, {SIG_NAME} and one *{suffix}); "
                          "install it by hand")
    print(f"\n      {heading(f'Release {tag}')} (this version: {current})")
    _show_notes(rel["notes"])
    if not prompt_yes(f"\n      Download and check {tag}? [y/N]: "):
        print("      Nothing downloaded.")
        return False
    # The next start runs code from this folder. It is created with the process
    # umask and is not restricted to this account, unlike reports and credentials.
    _private_update_dir()
    work = os.path.join(UPDATE_DIR, "download")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    try:
        name = zips[0]
        zip_path = os.path.join(work, "release.zip")
        download(rel["assets"][name][0], zip_path, UPDATE_MAX_DOWNLOAD_MB * _MB)
        sums_path, sig_path = os.path.join(work, SUMS_NAME), os.path.join(work, SIG_NAME)
        download(rel["assets"][SUMS_NAME][0], sums_path, 64 * 1024)
        download(rel["assets"][SIG_NAME][0], sig_path, 16 * 1024)
        with open(sums_path, "rb") as fh:
            sums = fh.read()
        with open(sig_path, encoding="utf-8", errors="replace") as fh:
            sig = fh.read()
        version = stage(zip_path, sums, sig, name, _require_newer(current))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f"      {version} passed the signature and checksum checks and is ready.")
    return True


def from_zip_file(current: str) -> bool:
    """Choice 2: a zip copied in by hand, with SHA256SUMS and SHA256SUMS.minisig in the same folder."""
    raw = input("      Path to the release zip (Enter cancels): ").strip().strip('"')
    if not raw:
        print("      Cancelled.")
        return False
    zip_path = os.path.abspath(os.path.expanduser(raw))
    folder = os.path.dirname(zip_path)
    sums_path, sig_path = os.path.join(folder, SUMS_NAME), os.path.join(folder, SIG_NAME)
    for path in (zip_path, sums_path, sig_path):
        if not os.path.isfile(path):
            raise UpdateError(f"{clean_for_terminal(path)[:200]} is missing (put the zip, {SUMS_NAME} and "
                              f"{SIG_NAME} from the release page in one folder)")
    if os.path.getsize(zip_path) > UPDATE_MAX_DOWNLOAD_MB * _MB:
        raise UpdateError(f"the zip is larger than {UPDATE_MAX_DOWNLOAD_MB} MB (UPDATE_MAX_DOWNLOAD_MB)")
    with open(sums_path, "rb") as fh:
        sums = fh.read(64 * 1024 + 1)
    with open(sig_path, encoding="utf-8", errors="replace") as fh:
        sig = fh.read(16 * 1024)
    # Same folder as a GitHub download: not restricted to this account.
    _private_update_dir()
    # Check and unpack a copy under .update: checking the file where it was put and
    # reopening it to unpack let anyone who can write that folder swap it in between.
    work = os.path.join(UPDATE_DIR, "download")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work)
    try:
        copy = os.path.join(work, "release.zip")
        shutil.copyfile(zip_path, copy)
        version = stage(copy, sums, sig, os.path.basename(zip_path), _require_newer(current))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(f"      {version} passed the signature and checksum checks and is ready.")
    return True


def roll_back(current: str) -> bool:
    """Choice 3: stage the version the last update replaced. True when staged.

    Only the marker is written, naming .update/previous/; the tree is not
    moved. A failed write leaves no marker, and a later update cannot delete
    the earlier version, because staging an update never touches previous/.
    """
    previous = read_version(PREVIOUS_DIR)
    if not previous:
        print("      There is no earlier version to roll back to.")
        return False
    if not prompt_yes(f"      Switch back from {current} to {previous}? [y/N]: "):
        print("      Not rolled back.")
        return False
    # print("DEBUG update: rollback marker names previous/")
    write_pending("rollback", previous, "previous")
    print(f"      {previous} is ready.")
    return True


def main() -> bool:
    """Menu U (release). True when an update or rollback is staged; main.py then restarts to apply it."""
    current = read_version(REPO_ROOT) or "(unknown)"
    while True:
        previous = read_version(PREVIOUS_DIR)
        print(f"\n      {heading('Update the toolkit')}   this version: {current}")
        action, _tree = read_pending()
        if action:
            word = "A rollback" if action == "rollback" else "An update"
            print(f"      {dim(f'{word} is already staged; it is applied at the next start.')}")
        print(f"      {step('1)')} Check for an update   {dim('(GitHub)')}")
        print(f"      {step('2)')} Update from a zip file {dim('(zip, SHA256SUMS and SHA256SUMS.minisig in one folder)')}")
        choices = ["1", "2"]
        if previous:
            print(f"      {step('3)')} Roll back to {previous}")
            choices.append("3")
        print(f"      {step('B)')} Back")
        choices.append("b")
        pick = prompt_choice(f"      Select {', '.join(c.upper() for c in choices)}: ", choices)
        if pick == "b":
            return False
        try:
            staged = {"1": check_github, "2": from_zip_file, "3": roll_back}[pick](current)
        except (UpdateError, UpdateVerifyError) as exc:
            print_error("E29", f"Update refused: {exc}", "Nothing was changed; this version keeps running.")
            continue
        except OSError as exc:
            print_error("E29", f"Update failed: {exc}", "Nothing was changed; this version keeps running.")
            continue
        if staged:
            if prompt_yes("      Restart now to switch? [Y/n]: ", default_yes=True):
                return True
            print("      It switches at the next start.")
            return False

