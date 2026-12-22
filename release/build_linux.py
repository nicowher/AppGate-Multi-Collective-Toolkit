"""Build the Linux x86_64 release zip (from any OS). Maintainer use only; not shipped in release zips.

Usage:
    python release/build_linux.py <repo> <commit> <version> <work dir> <out.zip>

Wheels: pip download per supported Python (PYTHON_SUPPORTED_MIN to _MAX) for
manylinux up to glibc 2.28 (RHEL 8 and 9), hash-checked against
app/vendor/requirements.txt, then unpacked with the toolkit's own rules (pin
check, shadowed abi3 builds skipped). <work dir> is emptied first.

Everything sits under AppGate-Multi-Collective-Toolkit/ (no version in the
name, so menu U can update in place). Left out: the Windows and macOS
launchers, .gitattributes, this release/ folder, __pycache__.
"""
import io
import os
import shutil
import subprocess
import sys
import zipfile

ROOT = "AppGate-Multi-Collective-Toolkit/"
SKIP_TOP = {"MultiCollectiveToolkit-Windows.bat", "MultiCollectiveToolkit-macOS.command", ".gitattributes", "release"}
PLATFORMS = ["manylinux_2_28_x86_64", "manylinux_2_17_x86_64", "manylinux2014_x86_64"]


def main() -> int:
    """Fetch and check the Linux wheels, then write the zip."""
    if len(sys.argv) != 6:
        print(__doc__)
        return 2
    repo, commit, version, work, out = sys.argv[1:6]
    sys.path.insert(0, os.path.join(repo, "app"))
    from core import vendor

    req = os.path.join(repo, "app", "vendor", "requirements.txt")
    wheels_dir = os.path.join(work, "wheels")
    site_dir = os.path.join(work, "site")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(wheels_dir)
    os.makedirs(site_dir)
    for target in vendor._target_pythons():
        cmd = [sys.executable, "-m", "pip", "download", "-q", "--disable-pip-version-check", "--require-hashes",
               "--only-binary=:all:", "--implementation", "cp", "--python-version", target]
        for plat in PLATFORMS:
            cmd += ["--platform", plat]
        cmd += ["-r", req, "-d", wheels_dir]
        before = set(os.listdir(wheels_dir))
        subprocess.run(cmd, check=True)
        print(f"Python {target}: {sorted(set(os.listdir(wheels_dir)) - before)}")

    names = sorted(n for n in os.listdir(wheels_dir) if n.endswith(".whl"))
    pins = vendor._pinned_wheels()
    for name in names:
        allowed = pins.get(vendor._wheel_name_version(name)) or set()
        if vendor._file_sha256(os.path.join(wheels_dir, name)) not in allowed:
            raise SystemExit(f"not in the pin: {name}")
        if "win_" in name or "macosx" in name:
            raise SystemExit(f"not a Linux wheel: {name}")
    shadowed = vendor._shadowed_abi3_wheels(names)
    for name in names:
        if name not in shadowed:
            vendor._extract_wheel(os.path.join(wheels_dir, name), site_dir)

    raw = subprocess.run(["git", "-C", repo, "archive", "--format=zip", commit],
                         check=True, capture_output=True).stdout
    src = zipfile.ZipFile(io.BytesIO(raw))
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for info in src.infolist():
            if info.filename.split("/")[0] in SKIP_TOP:
                continue
            new = zipfile.ZipInfo(ROOT + info.filename, date_time=info.date_time)
            new.external_attr = info.external_attr
            new.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(new, src.read(info) if not info.is_dir() else b"")

        def add(full: str, arc: str, mode: int) -> None:
            """One file with Unix permission bits (the zip is built on Windows too)."""
            info = zipfile.ZipInfo(arc)
            info.external_attr = mode << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(full, "rb") as fh:
                z.writestr(info, fh.read())

        for dirpath, dirnames, filenames in os.walk(site_dir):
            dirnames[:] = [d for d in dirnames if d != "__pycache__"]
            for fname in filenames:
                if fname.endswith((".pyc", ".pyo")):
                    continue
                full = os.path.join(dirpath, fname)
                rel = os.path.relpath(full, site_dir).replace(os.sep, "/")
                add(full, ROOT + "app/vendor/site/" + rel, 0o100644)
        for name in names:
            if name not in shadowed:
                add(os.path.join(wheels_dir, name), ROOT + "app/vendor/wheels/" + name, 0o100644)
        rel_info = zipfile.ZipInfo(ROOT + "app/vendor/RELEASE")
        rel_info.external_attr = 0o100644 << 16
        z.writestr(rel_info, version + "\n")
        # The release's untouched config.py, for menu U's settings merge.
        base_info = zipfile.ZipInfo(ROOT + "app/.release-config.py")
        base_info.external_attr = 0o100644 << 16
        base_info.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(base_info, src.read("app/config.py"))
        d = zipfile.ZipInfo(ROOT + "certs/")
        d.external_attr = (0o40755 << 16) | 0x10
        z.writestr(d, b"")
    print("wheels:", len(names) - len(shadowed), "left out (shadowed):", sorted(shadowed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
