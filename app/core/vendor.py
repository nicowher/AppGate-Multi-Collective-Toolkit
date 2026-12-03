"""Bundled dependencies: vendor/wheels and vendor/site, and installing a missing package.

Split out of core/utils.py. Imports nothing from core.utils on purpose: core.utils
imports this module first, so vendor/site is on sys.path before any tool imports
paramiko, requests or pysnmp (an air-gapped box has no other copy).
"""
import hashlib
import importlib
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import zipfile
from typing import Dict

from config import PIP_INSTALL_TIMEOUT, PIP_UPGRADE_TIMEOUT, VENDOR_DOWNLOAD_TIMEOUT

# This file lives in app/core/; vendor/ sits under app/.
APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


VENDOR_DIR = os.path.join(APP_DIR, "vendor")


VENDOR_WHEELS = os.path.join(VENDOR_DIR, "wheels")


VENDOR_SITE = os.path.join(VENDOR_DIR, "site")
# Menu U installs here; the next start swaps it in for vendor/site (see upgrade_vendor_packages).
VENDOR_STAGING = VENDOR_SITE + ".new"
# Written last into the staging folder, only after pip succeeded.
_STAGING_DONE = ".menu-u-complete"


VENDOR_REQUIREMENTS = os.path.join(VENDOR_DIR, "requirements.txt")


def _norm_dist(name: str) -> str:
    """Wheel names and pin names use different separators for the same package."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _wheel_name_version(filename: str) -> tuple:
    """Distribution name and version from a wheel file name, so an extract can be matched against the pinned hashes."""
    base = filename[:-4] if filename.lower().endswith(".whl") else filename
    parts = base.split("-")
    for i, part in enumerate(parts):
        if i and part[:1].isdigit():
            return _norm_dist("-".join(parts[:i])), part
    return "", ""


def _pinned_wheels() -> Dict[tuple, set]:
    """Refuse extract when the pin file is missing. A swapped wheel must not become importable."""
    if not os.path.isfile(VENDOR_REQUIREMENTS):
        raise ValueError("Refusing wheel extract; pin file is missing")
    pins: Dict[tuple, set] = {}
    current = None
    with open(VENDOR_REQUIREMENTS, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.split("#", 1)[0].strip().rstrip("\\").strip()
            if not line:
                continue
            if "==" in line and not line.startswith("--"):
                name, _, ver = line.partition("==")
                current = (_norm_dist(name), ver.strip())
                pins.setdefault(current, set())
            elif line.startswith("--hash=sha256:") and current:
                pins[current].add(line.split("sha256:", 1)[1].strip().lower())
    return pins


def _file_sha256(path: str) -> str:
    """Hash a wheel in chunks to compare with the pin before it is unpacked."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _extract_wheel(wheel_path: str, dest: str) -> None:
    """A .. member can write outside vendor/site. Refuse the wheel before any extract."""
    root = os.path.realpath(dest)
    os.makedirs(root, exist_ok=True)
    with zipfile.ZipFile(wheel_path) as zf:
        for info in zf.infolist():
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
                raise ValueError(f"Refusing absolute wheel member: {info.filename}")
            target = os.path.realpath(os.path.join(root, info.filename))
            if target != root and not target.startswith(root + os.sep):
                raise ValueError(f"Refusing wheel member outside {dest}: {info.filename}")
        zf.extractall(root)


def _dir_has_entries(path: str) -> bool:
    """True when the folder holds anything. The scan is closed at once: an open
    handle on Windows can block menu U from replacing the vendor folder."""
    with os.scandir(path) as entries:
        return any(entries)


def ensure_vendor_site() -> None:
    """Put unpacked wheels on sys.path before imports. An empty site extracts a wheel only after its hash matches the pin."""
    _swap_staged_site()
    if os.path.isdir(VENDOR_WHEELS) and (
        not os.path.isdir(VENDOR_SITE) or not _dir_has_entries(VENDOR_SITE)
    ):
        os.makedirs(VENDOR_SITE, exist_ok=True)
        pins = _pinned_wheels()
        for name in os.listdir(VENDOR_WHEELS):
            if not name.endswith(".whl"):
                continue
            ident = _wheel_name_version(name)
            allowed = pins.get(ident) or set()
            path = os.path.join(VENDOR_WHEELS, name)
            # print(f"DEBUG wheel: name={name!r} pinned={bool(allowed)}")
            if not allowed or _file_sha256(path) not in allowed:
                raise ValueError(f"Refusing wheel not in the pin: {name}")
            _extract_wheel(path, VENDOR_SITE)
    if os.path.isdir(VENDOR_SITE) and VENDOR_SITE not in sys.path:
        sys.path.append(VENDOR_SITE)


def vendor_has_wheels() -> bool:
    """True when menu D has already fetched wheels, so an air-gapped host can install without network."""
    return os.path.isdir(VENDOR_WHEELS) and any(
        name.endswith((".whl", ".tar.gz", ".zip"))
        for name in os.listdir(VENDOR_WHEELS)
    )


def _pip_pinned(extra: list, timeout: int, target: str = "") -> None:
    """Install only the saved hashes, into vendor/site (or target), not the system interpreter."""
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--require-hashes",
            "--no-deps",
            "-r",
            VENDOR_REQUIREMENTS,
            "--target",
            target or VENDOR_SITE,
            *extra,
        ],
        check=True,
        timeout=timeout,
    )


def install_from_vendor(package: str) -> bool:
    """Install the pinned set from vendor/wheels. A bare name is not accepted."""
    if not vendor_has_wheels():
        return False
    print(f"      Installing pinned deps for {package} from vendor/wheels ...", file=sys.stderr)
    try:
        os.makedirs(VENDOR_SITE, exist_ok=True)
        _pip_pinned(
            ["--no-index", "--find-links", VENDOR_WHEELS],
            PIP_INSTALL_TIMEOUT,
        )
        if VENDOR_SITE not in sys.path:
            sys.path.append(VENDOR_SITE)
        return True
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        print(f"      vendor install of {package} failed: {exc}", file=sys.stderr)
        return False


def download_vendor_wheels() -> None:
    """Fetch wheels for VENDOR_PACKAGES into vendor/wheels (needs network), then unpack to site."""
    os.makedirs(VENDOR_WHEELS, exist_ok=True)
    print(f"Downloading pinned deps into {VENDOR_WHEELS} ...", file=sys.stderr)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "download",
            "--require-hashes",
            "-r",
            VENDOR_REQUIREMENTS,
            "-d",
            VENDOR_WHEELS,
        ],
        check=True,
        timeout=VENDOR_DOWNLOAD_TIMEOUT,
    )
    os.makedirs(VENDOR_SITE, exist_ok=True)
    # Same rule as ensure_vendor_site: pip checked only what it just downloaded,
    # and a wheel left from an older pin (or placed in the folder) was unpacked
    # unchecked and became importable. Every wheel is checked before any extract.
    pins = _pinned_wheels()
    wheels = [name for name in sorted(os.listdir(VENDOR_WHEELS)) if name.endswith(".whl")]
    for name in wheels:
        allowed = pins.get(_wheel_name_version(name)) or set()
        # print(f"DEBUG menu D: wheel={name!r} pinned={bool(allowed)}")
        if not allowed or _file_sha256(os.path.join(VENDOR_WHEELS, name)) not in allowed:
            raise ValueError(f"Refusing wheel not in the pin: {name}. Remove it from {VENDOR_WHEELS} and run menu D again.")
    for name in wheels:
        _extract_wheel(os.path.join(VENDOR_WHEELS, name), VENDOR_SITE)
    ensure_vendor_site()
    print(f"Unpacked wheels into {VENDOR_SITE}", file=sys.stderr)


def pin_mismatches() -> list:
    """Pinned packages whose loaded version differs from vendor/requirements.txt, as "name loaded X, pinned Y".

    vendor/site comes after Python's own packages on sys.path on purpose (a
    git clone may use the interpreter's set), so a copy installed in Python
    wins and the hash-pinned set is bypassed with no word. Start-up uses this
    to say so. Empty when nothing is pinned, nothing differs, or a package is
    not installed at all (a missing package has its own E15 path).
    """
    from importlib import metadata

    pins = {}
    try:
        with open(VENDOR_REQUIREMENTS, encoding="utf-8") as fh:
            for line in fh:
                m = re.match(r"^\s*([A-Za-z0-9_.-]+)==([^\s\;]+)", line)
                if m:
                    pins[m.group(1)] = m.group(2)
    except OSError:
        return []
    out = []
    for name, pinned in sorted(pins.items()):
        try:
            loaded = metadata.version(name)
        except metadata.PackageNotFoundError:
            continue
        if loaded != pinned:
            out.append(f"{name} loaded {loaded}, pinned {pinned}")
    # print(f"DEBUG deps: pin mismatches={out}")
    return out


def upgrade_vendor_packages() -> str:
    """Menu U: install the pinned set into a fresh vendor/site.new. Returns that folder.

    Installing over vendor/site did nothing: pip --target skips every package
    folder that already exists (it only warns), so menu U said "reinstalled"
    and left a damaged or stale vendor/site as it was. Replacing it in place
    cannot work either while the toolkit runs, because Windows keeps its loaded
    .pyd files open. So the set goes into an empty staging folder, marked
    complete only when pip succeeds, and ensure_vendor_site swaps it in at the
    next start, before any vendored package is imported. A newer PyPI release
    is still refused (hashes).
    """
    print("Installing the pinned vendor set into vendor/site.new ...", file=sys.stderr)
    shutil.rmtree(VENDOR_STAGING, ignore_errors=True)
    os.makedirs(VENDOR_STAGING, exist_ok=True)
    try:
        _pip_pinned([], PIP_UPGRADE_TIMEOUT, target=VENDOR_STAGING)
    except BaseException:
        shutil.rmtree(VENDOR_STAGING, ignore_errors=True)
        raise
    with open(os.path.join(VENDOR_STAGING, _STAGING_DONE), "w", encoding="utf-8") as fh:
        fh.write("complete\n")
    return VENDOR_STAGING


def _swap_staged_site() -> None:
    """At start-up: replace vendor/site with a complete vendor/site.new from menu U.

    Runs before anything is imported from vendor/site, so no file in it is
    open. An incomplete staging folder (pip failed or was stopped) is left
    alone and never used. A failed swap keeps the current vendor/site.
    """
    if not os.path.isfile(os.path.join(VENDOR_STAGING, _STAGING_DONE)):
        return
    old = VENDOR_SITE + ".old"
    try:
        shutil.rmtree(old, ignore_errors=True)
        if os.path.isdir(VENDOR_SITE):
            os.replace(VENDOR_SITE, old)
        os.replace(VENDOR_STAGING, VENDOR_SITE)
        os.remove(os.path.join(VENDOR_SITE, _STAGING_DONE))
        importlib.invalidate_caches()
        print("      Using the vendor set installed by menu U.", file=sys.stderr)
    except OSError as exc:
        # print(f"DEBUG deps: swap failed {type(exc).__name__}")
        if not os.path.isdir(VENDOR_SITE) and os.path.isdir(old):
            os.replace(old, VENDOR_SITE)
        print(f"      Could not switch to the vendor set from menu U ({exc}); keeping the current one.",
              file=sys.stderr)
        return
    shutil.rmtree(old, ignore_errors=True)


def ensure_package(package: str, import_name: str) -> None:
    """Load a missing dependency from vendor/site (no pip). Git clones may pip."""
    from core.utils import is_yes, print_error  # not at module level: core.utils imports this module
    ensure_vendor_site()
    if importlib.util.find_spec(import_name) is not None:
        return
    print(f"Missing required package: {package}", file=sys.stderr)
    site_ok = os.path.isdir(VENDOR_SITE) and _dir_has_entries(VENDOR_SITE)
    if site_ok:
        print_error(
            "E15",
            f"Package {package} is not importable from vendor/site",
            "vendor/site must match this OS and Python. Run menu D on this machine.",
        )
        sys.exit(1)
    if install_from_vendor(package) and importlib.util.find_spec(import_name) is not None:
        return
    answer = input(f"Install pinned {package} into vendor/site (needs network)? [y/N]: ").strip().lower()
    if is_yes(answer, default_yes=False):
        os.makedirs(VENDOR_SITE, exist_ok=True)
        _pip_pinned([], PIP_INSTALL_TIMEOUT)
        if VENDOR_SITE not in sys.path:
            sys.path.append(VENDOR_SITE)
        return
    print_error(
        "E15",
        f"Package {package} is not installed",
        "Use a 1.0 release zip (vendor/site) or run menu D, copy app/vendor/, rerun.",
    )
    sys.exit(1)


# Put vendor/site on sys.path as soon as this module loads (see module docstring).
ensure_vendor_site()
