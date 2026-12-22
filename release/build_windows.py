"""Build the Windows release zip. Maintainer use only; not shipped in release zips.

Usage:
    python release/build_windows.py <repo> <commit> <version> <out.zip>

Contents: git archive of <commit>, app/vendor/site and app/vendor/wheels from
this working copy, app/vendor/RELEASE (the version, which also marks a release
install), app/.release-config.py (the untouched config.py, which menu U
compares against so only the operator's changed settings carry over), and an
empty certs/. Everything sits under one folder with no
version in its name (AppGate-Multi-Collective-Toolkit/), so an install that
menu U updates in place is not left in a folder named after an old version.

Left out: the Linux and macOS launchers, .gitattributes, this release/ folder,
__pycache__ and .pyc files, and any abi3 wheel shadowed by an older abi3 build
of the same package (it is never unpacked, see core.vendor._shadowed_abi3_wheels).
Run menu D first so app/vendor holds every supported Python's wheels.
"""
import io
import os
import subprocess
import sys
import zipfile

# One folder name for every version: menu U updates in place.
ROOT = "AppGate-Multi-Collective-Toolkit/"
SKIP_TOP = {"MultiCollectiveToolkit-Linux.sh", "MultiCollectiveToolkit-macOS.command", ".gitattributes", "release"}


def main() -> int:
    """Write the zip and print what went in."""
    if len(sys.argv) != 5:
        print(__doc__)
        return 2
    repo, commit, version, out = sys.argv[1:5]
    sys.path.insert(0, os.path.join(repo, "app"))
    from core.vendor import _shadowed_abi3_wheels

    raw = subprocess.run(["git", "-C", repo, "archive", "--format=zip", commit],
                         check=True, capture_output=True).stdout
    src = zipfile.ZipFile(io.BytesIO(raw))
    count = 0
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for info in src.infolist():
            if info.filename.split("/")[0] in SKIP_TOP:
                continue
            data = src.read(info) if not info.is_dir() else b""
            new = zipfile.ZipInfo(ROOT + info.filename, date_time=info.date_time)
            new.external_attr = info.external_attr
            new.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(new, data)
            count += 1
        vendor = os.path.join(repo, "app", "vendor")
        for dirpath, dirnames, filenames in os.walk(os.path.join(vendor, "site")):
            dirnames[:] = [d for d in dirnames if d != "__pycache__"]
            for name in filenames:
                if name.endswith((".pyc", ".pyo")):
                    continue
                full = os.path.join(dirpath, name)
                z.write(full, ROOT + os.path.relpath(full, repo).replace(os.sep, "/"))
                count += 1
        wheels_dir = os.path.join(vendor, "wheels")
        wheels = sorted(n for n in os.listdir(wheels_dir) if n.endswith(".whl"))
        shadowed = _shadowed_abi3_wheels(wheels)
        for name in wheels:
            if name in shadowed:
                print("left out (shadowed):", name)
                continue
            z.write(os.path.join(wheels_dir, name), ROOT + "app/vendor/wheels/" + name)
            count += 1
        z.writestr(ROOT + "app/vendor/RELEASE", version + "\n")
        # The release's untouched config.py: menu U's next update compares the
        # operator's config.py against it, so only changed settings carry over.
        z.writestr(ROOT + "app/.release-config.py", src.read("app/config.py"))
        d = zipfile.ZipInfo(ROOT + "certs/")
        d.external_attr = (0o40755 << 16) | 0x10
        z.writestr(d, b"")
    print("entries:", count + 3, "wheels:", len(wheels) - len(shadowed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
