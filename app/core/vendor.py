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
import warnings
import zipfile
from typing import Dict

from config import (
    PIP_INSTALL_TIMEOUT,
    PIP_UPGRADE_TIMEOUT,
    PYTHON_SUPPORTED_MAX,
    PYTHON_SUPPORTED_MIN,
    VENDOR_DOWNLOAD_TIMEOUT,
)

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


def is_release() -> bool:
    """True in a GitHub release zip: the pack step drops vendor/RELEASE there (gitignored in the source tree)."""
    return os.path.isfile(os.path.join(VENDOR_DIR, "RELEASE"))


def quiet_requests_charset_warning() -> None:
    """Hide requests' "Unable to find acceptable character detection dependency" warning.

    requests warns when neither chardet nor charset_normalizer imports. On a
    fapolicyd or noexec host that is a side effect of the same refused files
    that E15 reports, but the warning (printed with its own source line, once
    per import attempt) came first and looked like a separate missing package.
    The toolkit reads JSON, so requests works without either package; a real
    load failure is still reported as E15 naming the file. Runs when this
    module is imported, which is before any tool imports requests.
    """
    warnings.filterwarnings(
        "ignore",
        message=r"Unable to find acceptable character detection dependency",
        module=r"requests(\..*)?$",
    )
    # print("DEBUG vendor: requests charset warning filtered")


quiet_requests_charset_warning()


def add_vendor_site_to_path() -> None:
    """Put vendor/site on sys.path: first in a release zip, last in a git clone.

    A release ships the hash-pinned set and runs nothing else, so it goes
    ahead of the interpreter's own packages: an older cryptography, paramiko
    or urllib3 installed in that Python must not be used instead. It stays
    behind the app folder (index 0), so a toolkit module is never shadowed. A
    git clone keeps it last on purpose, so a developer may use the
    interpreter's set (start-up names any version that differs from the pin).
    A path already on sys.path is moved, not added twice.
    """
    release = is_release()
    if VENDOR_SITE in sys.path:
        if not release or sys.path.index(VENDOR_SITE) <= 1:
            return
        sys.path.remove(VENDOR_SITE)
    if release:
        sys.path.insert(1 if sys.path else 0, VENDOR_SITE)
    else:
        sys.path.append(VENDOR_SITE)
    # print(f"DEBUG vendor: site at sys.path[{sys.path.index(VENDOR_SITE)}] release={release}")


def _wheel_tags(filename: str) -> tuple:
    """(python tags, abi tags, platform) from a wheel file name; empty sets when the name is not a wheel name.

    A compressed tag such as cp315-abi3.abi3t holds several values joined by dots.
    """
    base = filename[:-4] if filename.lower().endswith(".whl") else filename
    parts = base.split("-")
    if len(parts) < 5:
        return set(), set(), ""
    return set(parts[-3].split(".")), set(parts[-2].split(".")), parts[-1]


def _shadowed_abi3_wheels(names: list) -> set:
    """Wheels to leave unpacked because an older abi3 build of the same package already covers them.

    Two abi3 builds of one package (cryptography cp311-abi3 and cp315-abi3)
    hold a compiled module with the same file name. Unpacked into one
    vendor/site, the later one overwrites the earlier, and a cp315 build then
    fails to load on 3.11 to 3.14. An abi3 build runs on every later Python, so
    the one with the lowest cpXY tag is kept for each package, version and
    platform. Version-specific builds (cp311-cp311) are never dropped: their
    module names carry the version, so they sit side by side.
    """
    best: Dict[tuple, tuple] = {}
    for name in names:
        py_tags, abi_tags, plat = _wheel_tags(name)
        if "abi3" not in abi_tags:
            continue
        floors = [int(t[2:]) for t in py_tags if re.fullmatch(r"cp3\d+", t)]
        if not floors:
            continue
        key = (_wheel_name_version(name), plat)
        rank = (min(floors), name)
        if key not in best or rank < best[key]:
            best[key] = rank
    kept = {rank[1] for rank in best.values()}
    shadowed = set()
    for name in names:
        py_tags, abi_tags, plat = _wheel_tags(name)
        if "abi3" in abi_tags and (_wheel_name_version(name), plat) in best and name not in kept:
            shadowed.add(name)
    # print(f"DEBUG vendor: shadowed abi3 wheels={sorted(shadowed)}")
    return shadowed


def _target_pythons() -> list:
    """Python versions menu D fetches builds for: each minor version from the supported floor to the ceiling.

    The floor keeps its micro version (3.11.5) because pip checks a package's
    Requires-Python against it (pysnmp needs 3.11.5). The running Python is
    added when it is outside that range, so menu D still serves the Python it
    runs on.
    """
    from core.pycheck import range_problem
    from config import PYTHON_RECOMMENDED_MIN

    problem = range_problem(PYTHON_SUPPORTED_MIN, PYTHON_SUPPORTED_MAX, PYTHON_RECOMMENDED_MIN)
    if problem:
        # Start-up already stops on this (E22); kept here so menu D never runs on it.
        raise ValueError(problem)
    lo_major, lo_minor = PYTHON_SUPPORTED_MIN[0], PYTHON_SUPPORTED_MIN[1]
    hi_minor = PYTHON_SUPPORTED_MAX[1]
    out = []
    for minor in range(lo_minor, hi_minor + 1):
        if minor == lo_minor and len(PYTHON_SUPPORTED_MIN) > 2:
            out.append(".".join(str(p) for p in PYTHON_SUPPORTED_MIN))
        else:
            out.append(f"{lo_major}.{minor}")
    running = f"{sys.version_info[0]}.{sys.version_info[1]}"
    if not any(v == running or v.startswith(running + ".") for v in out):
        out.append(running)
    return out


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
        _unpack_pinned_wheels(VENDOR_SITE)
    if os.path.isdir(VENDOR_SITE):
        add_vendor_site_to_path()


def _unpack_pinned_wheels(dest: str) -> int:
    """Unpack every pinned wheel in vendor/wheels into dest. Returns how many; a wheel not in the pin stops it.

    One rule for the first start and for menu U: each wheel's hash must be in
    the pin, and of several abi3 builds of one package only the oldest is
    unpacked (it runs on every later Python; see _shadowed_abi3_wheels). The
    per-version builds (cffi, charset_normalizer) sit side by side, so the
    folder serves every supported Python that menu D fetched wheels for.
    """
    if not os.path.isdir(VENDOR_WHEELS):
        return 0
    pins = _pinned_wheels()
    names = [name for name in sorted(os.listdir(VENDOR_WHEELS)) if name.endswith(".whl")]
    shadowed = _shadowed_abi3_wheels(names)
    count = 0
    for name in names:
        if name in shadowed:
            continue
        ident = _wheel_name_version(name)
        allowed = pins.get(ident) or set()
        path = os.path.join(VENDOR_WHEELS, name)
        # print(f"DEBUG wheel: name={name!r} pinned={bool(allowed)}")
        if not allowed or _file_sha256(path) not in allowed:
            raise ValueError(f"Refusing wheel not in the pin: {name}")
        _extract_wheel(path, dest)
        count += 1
    return count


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
        add_vendor_site_to_path()
        return True
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        print(f"      vendor install of {package} failed: {exc}", file=sys.stderr)
        return False


def download_vendor_wheels() -> None:
    """Fetch the pinned wheels for every supported Python into vendor/wheels (needs network), then unpack to site.

    One pip download per Python version: a vendor/ folder built on one Python
    and copied to an air-gapped host with another must still hold that host's
    builds (cffi and charset_normalizer are built per version). Binary wheels
    only, because pip refuses --python-version for a source build. The platform
    is the one menu D runs on.
    """
    os.makedirs(VENDOR_WHEELS, exist_ok=True)
    targets = _target_pythons()
    print(f"Downloading pinned deps for Python {', '.join(targets)} into {VENDOR_WHEELS} ...", file=sys.stderr)
    for target in targets:
        # print(f"DEBUG menu D: pip download for Python {target}")
        before = set(os.listdir(VENDOR_WHEELS))
        # Quiet pip: five full runs (14 "Collecting" lines each, plus the pip
        # upgrade notice) buried the lines that matter. pip still prints its
        # errors; one summary line per version follows.
        subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "download",
                "-q",
                "--disable-pip-version-check",
                "--require-hashes",
                "--only-binary=:all:",
                "--python-version",
                target,
                "-r",
                VENDOR_REQUIREMENTS,
                "-d",
                VENDOR_WHEELS,
            ],
            check=True,
            timeout=VENDOR_DOWNLOAD_TIMEOUT,
        )
        added = sorted(set(os.listdir(VENDOR_WHEELS)) - before)
        print(f"      Python {target}: {len(added)} new wheel(s)" + (f" ({', '.join(added)})" if added else ""),
              file=sys.stderr)
    os.makedirs(VENDOR_SITE, exist_ok=True)
    # Same rule as ensure_vendor_site: pip checked only what it just downloaded,
    # and a wheel left from an older pin (or placed in the folder) was unpacked
    # unchecked and became importable. Every wheel is checked before any extract,
    # the shadowed ones too, since they stay in the folder.
    pins = _pinned_wheels()
    wheels = [name for name in sorted(os.listdir(VENDOR_WHEELS)) if name.endswith(".whl")]
    for name in wheels:
        allowed = pins.get(_wheel_name_version(name)) or set()
        # print(f"DEBUG menu D: wheel={name!r} pinned={bool(allowed)}")
        if not allowed or _file_sha256(os.path.join(VENDOR_WHEELS, name)) not in allowed:
            raise ValueError(f"Refusing wheel not in the pin: {name}. Remove it from {VENDOR_WHEELS} and run menu D again.")
    # A newer abi3 build of a package already covered by an older one would
    # overwrite its compiled module on unpack, so it is not unpacked. It stays
    # in vendor/wheels: deleting it made pip fetch it again (about 4 MB) on
    # every menu D. The release build leaves it out of the zip.
    shadowed = _shadowed_abi3_wheels(wheels)
    for name in sorted(shadowed):
        print(f"      Not unpacked: {name} (an older abi3 build of it covers every supported Python)", file=sys.stderr)
    for name in wheels:
        if name not in shadowed:
            _extract_wheel(os.path.join(VENDOR_WHEELS, name), VENDOR_SITE)
    ensure_vendor_site()
    print(f"Unpacked wheels into {VENDOR_SITE}", file=sys.stderr)


def vendor_missing_files(limit: int = 10) -> list:
    """Files the bundled packages list in their RECORD that are not in vendor/site (at most limit, relative paths).

    A copy that lost a file (a build step that dropped every path with
    "certs" in it took requests/certs.py) failed later with a misleading
    "circular import" message. RECORD is read from each package's
    .dist-info, so no wheels are needed. Compiled caches (.pyc) and files
    outside the site folder (scripts) are not checked.
    """
    import csv

    missing: list = []
    if not os.path.isdir(VENDOR_SITE):
        return missing
    for entry in sorted(os.listdir(VENDOR_SITE)):
        record = os.path.join(VENDOR_SITE, entry, "RECORD")
        if not entry.endswith(".dist-info") or not os.path.isfile(record):
            continue
        try:
            with open(record, encoding="utf-8", newline="") as fh:
                rows = list(csv.reader(fh))
        except (OSError, ValueError):
            continue
        for row in rows:
            rel = (row[0] if row else "").strip()
            if not rel or rel.startswith("..") or rel.endswith(".pyc") or ".dist-info/" in rel:
                continue
            if not os.path.exists(os.path.join(VENDOR_SITE, rel)):
                missing.append(rel)
                if len(missing) >= limit:
                    return missing
    # print(f"DEBUG vendor: missing files={missing}")
    return missing


def pin_mismatches() -> list:
    """Pinned packages whose loaded version differs from vendor/requirements.txt, as "name loaded X, pinned Y".

    In a git clone vendor/site comes after Python's own packages on sys.path
    on purpose (the interpreter's set may be used), so a copy installed in
    Python wins over the pin. Start-up uses this to say so. A release zip puts
    vendor/site first (add_vendor_site_to_path), so this stays empty there. Empty when nothing is pinned, nothing differs, or a package is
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
        # pip installs builds for the running Python only (under 3.15 that is
        # the cp315-only cryptography). The swap replaces the whole vendor/site,
        # so add every other version's builds from vendor/wheels the way the
        # first start does; otherwise the same folder stops loading on 3.14.
        added = _unpack_pinned_wheels(VENDOR_STAGING)
        if not added:
            print(f"      WARNING: vendor/site.new holds builds for Python {sys.version_info.major}."
                  f"{sys.version_info.minor} only (vendor/wheels is empty). Run menu D to add the other "
                  "supported versions before using this folder with another Python.", file=sys.stderr)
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


def load_failure_hint(exc: BaseException) -> str:
    """The next step for a package that is present but does not load, chosen by the cause.

    "Operation not permitted" (EPERM) is not a wrong build: an allow-listing
    service (fapolicyd on RHEL STIG hosts) refused the file, or the folder is
    on a noexec mount, where compiled libraries cannot be loaded. Sending the
    operator to menu D for a file that is present and correct wasted the run.
    A missing file inside a package is a damaged copy. Anything else is the
    usual wrong-build case.
    """
    text = str(exc)
    if getattr(exc, "errno", None) == 1 or "Operation not permitted" in text or "failed to map segment" in text:
        return ("The file was refused, not missing: on Linux, check fapolicyd (sudo ausearch -m FANOTIFY -ts recent) "
                "and that the toolkit is not on a noexec mount (findmnt -T . -o TARGET,OPTIONS); trust the toolkit "
                "folder with fapolicyd-cli, or move it off the noexec mount.")
    if isinstance(exc, FileNotFoundError) or "No such file" in text:
        return "A file of this package is missing from vendor/site: reinstall the toolkit from its release zip, or run menu D."
    return "vendor/site must match this OS and Python. Use a supported Python, or run menu D on this machine."


def is_local_load_error(exc: BaseException) -> bool:
    """True for a local file or package that could not be read or loaded, as opposed to a network or Controller error.

    requests' own errors are OSError too, but they carry no file name; a
    refused or missing file does (PermissionError, FileNotFoundError), and a
    package that cannot load is an ImportError. Used so a refused local file
    is not reported as a Controller login failure.
    """
    return isinstance(exc, ImportError) or (isinstance(exc, OSError) and bool(getattr(exc, "filename", None)))


def _forget_partial_import(import_name: str) -> None:
    """Drop a half-imported package from sys.modules so a second import shows the real error.

    After one file inside a package was refused, Python keeps the half-loaded
    package, and the next import reports "cannot import name ... (most likely
    due to a circular import)", which hides the file that was refused.
    """
    for name in [n for n in sys.modules if n == import_name or n.startswith(import_name + ".")]:
        sys.modules.pop(name, None)


def ensure_package(package: str, import_name: str, cause: BaseException = None) -> None:
    """Load a missing dependency from vendor/site (no pip). Git clones may pip.

    Callers reach this after their own import failed and pass that first
    error as cause, because it names the real problem (a refused or missing
    file); a second import of a half-loaded package only says "circular
    import". When the package is present but still does not load, this stops
    with E15 naming the cause and a hint chosen by it (load_failure_hint).
    """
    from core.utils import is_yes, print_error  # not at module level: core.utils imports this module
    ensure_vendor_site()
    if importlib.util.find_spec(import_name) is not None:
        _forget_partial_import(import_name)
        try:
            importlib.import_module(import_name)
        except (ImportError, OSError) as exc:
            first = cause if cause is not None else exc
            # print(f"DEBUG deps: {import_name} found but failed to load: first={first!r} again={exc!r}")
            print_error(
                "E15",
                f"Package {package} is installed but cannot load on Python "
                f"{sys.version_info[0]}.{sys.version_info[1]}: {first}",
                load_failure_hint(first),
            )
            sys.exit(1)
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
        add_vendor_site_to_path()
        return
    print_error(
        "E15",
        f"Package {package} is not installed",
        "Use a 1.0 release zip (vendor/site) or run menu D, copy app/vendor/, rerun.",
    )
    sys.exit(1)


# Put vendor/site on sys.path as soon as this module loads (see module docstring).
ensure_vendor_site()
