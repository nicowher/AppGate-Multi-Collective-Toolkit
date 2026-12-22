"""Write SHA256SUMS for the release zips and sign it (minisign format). Maintainer use only.

Usage:
    python release/sign_release.py <private key file> <version> <zip> [<zip> ...]

Writes SHA256SUMS and SHA256SUMS.minisig next to the first zip. Upload both
with the zips. The signature is then checked with the toolkit's own verifier
against app/core/release-signing.pub, so a release signed with a key the
toolkit does not trust is caught here, not on an operator's host.

The signature is minisign's prehashed form: Ed25519 over BLAKE2b-512 of
SHA256SUMS, plus a signature over that and the trusted comment (which names
the version), so minisign -Vm SHA256SUMS -p app/core/release-signing.pub
verifies it too.
"""
import base64
import getpass
import hashlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.join(os.path.dirname(HERE), "app")
sys.path.insert(0, APP)
sys.path.insert(1, os.path.join(APP, "vendor", "site"))

from cryptography.hazmat.primitives import serialization  # noqa: E402

from core.update_verify import file_sha256, load_release_public_key, verify_release_zip  # noqa: E402


def _load_key(path: str):
    """The private key and its key id, decrypted with the password typed now (never stored or printed)."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if data.get("format") != "appgate-toolkit-release-key-1":
        raise SystemExit(f"{path} is not a key file from release/make_signing_key.py")
    password = getpass.getpass("Private key password: ").encode("utf-8")
    try:
        key = serialization.load_pem_private_key(data["encrypted_pem"].encode("ascii"), password=password)
    except (ValueError, TypeError):
        raise SystemExit("Wrong password, or the key file is damaged.") from None
    return key, bytes.fromhex(data["key_id"])


def main() -> int:
    """Hash the zips, write and sign SHA256SUMS, then verify every zip as the toolkit will."""
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    key_path, version, zips = sys.argv[1], sys.argv[2], [os.path.abspath(z) for z in sys.argv[3:]]
    names = [os.path.basename(z) for z in zips]
    if len(set(names)) != len(names):
        raise SystemExit("Two zips have the same file name.")
    out_dir = os.path.dirname(zips[0])
    key, key_id = _load_key(key_path)
    sums = "".join(f"{file_sha256(z)}  {os.path.basename(z)}\n" for z in zips).encode("utf-8")
    sig = key.sign(hashlib.blake2b(sums, digest_size=64).digest())
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    trusted = f"AppGate Multi-Collective Toolkit {version} signed {stamp}"
    global_sig = key.sign(sig + trusted.encode("utf-8"))
    key_hex = key_id[::-1].hex().upper()
    minisig = (
        f"untrusted comment: signature from the AppGate Multi-Collective Toolkit release key {key_hex}\n"
        + base64.b64encode(b"ED" + key_id + sig).decode("ascii") + "\n"
        + f"trusted comment: {trusted}\n"
        + base64.b64encode(global_sig).decode("ascii") + "\n"
    )
    sums_path = os.path.join(out_dir, "SHA256SUMS")
    sig_path = os.path.join(out_dir, "SHA256SUMS.minisig")
    with open(sums_path, "wb") as fh:
        fh.write(sums)
    with open(sig_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(minisig)
    # Same check an installed toolkit makes, with the public key in the repository.
    public = load_release_public_key()
    for z in zips:
        verify_release_zip(z, sums, minisig, public_key=public)
    print(sums.decode("utf-8"), end="")
    print(f"Wrote and verified {sums_path} and {sig_path} (key {key_hex}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
