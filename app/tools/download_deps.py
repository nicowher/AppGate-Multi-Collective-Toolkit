"""Menu D: pip download the pinned hashes into app/vendor/wheels.

Menu U: reinstall that pin into vendor/site. It does not take a newer PyPI release.

Not part of the configure 8-step flow. Run D on a networked machine that
matches the target OS and Python, then copy the project (including
app/vendor/) to the air-gapped host. ensure_package() installs from
vendor/ before offering online pip.
"""
import os
import sys

_APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

from config import DEBUG, VENDOR_PACKAGES
from core.utils import print_error
from core.vendor import VENDOR_DIR, download_vendor_wheels, upgrade_vendor_packages


def main() -> None:
    """Menu D: fetch the pinned wheels on a networked machine for copying to an air-gapped host."""
    # print(f"DEBUG deps: vendor={VENDOR_DIR} packages={VENDOR_PACKAGES}")
    if DEBUG:
        print(f"      DEBUG deps: writing wheels to {VENDOR_DIR}", file=sys.stderr)
    try:
        download_vendor_wheels()
    except Exception as exc:
        print_error(
            "E15",
            f"Download failed: {exc}",
            "Needs network. Run menu D on a machine with the same OS (any supported Python).",
            "Then copy app/vendor/ to the air-gap host.",
        )
        sys.exit(1)
    print(f"Vendor cache ready in {VENDOR_DIR}", file=sys.stderr)
    print("Copy this folder to the air-gapped machine, then run the Multi-Collective Toolkit launcher.")


def upgrade_main() -> None:
    """Menu U: install the pinned set into vendor/site.new; the next start swaps it in. A newer release is not taken."""
    # print("DEBUG deps: reinstall pinned vendor set")
    if DEBUG:
        print(f"      DEBUG deps: reinstall the pinned set {VENDOR_PACKAGES} into vendor/site", file=sys.stderr)
    try:
        upgrade_vendor_packages()
    except Exception as exc:
        print_error(
            "E15",
            f"Upgrade failed: {exc}",
            "Menu U needs network. On air-gap use menu D wheels instead.",
        )
        sys.exit(1)
    # Not "reinstalled": the new set is staged and replaces vendor/site at the next start.
    print("Pinned vendor set installed into vendor/site.new. Restart the toolkit to switch to it.", file=sys.stderr)


if __name__ == "__main__":
    main()
