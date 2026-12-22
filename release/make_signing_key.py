"""Create the release signing key pair, once. Maintainer use only; not shipped in release zips.

Usage:
    python release/make_signing_key.py <private key file to create> <public key file to create>

The private key file holds the Ed25519 key encrypted with a password you type
(twice, hidden, at least 16 characters) and its minisign key id. Keep it on
the build computer with an offline backup; never put it in the repository, a
release zip or a shared folder. Whoever has it and its password can sign a
release every installed toolkit will accept.

The public key file is in minisign format. Commit it as
app/core/release-signing.pub: the toolkit checks every update against it, and
minisign -Vm SHA256SUMS -p <that file> checks a release by hand.

Neither file is overwritten if it exists.
"""
import base64
import getpass
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "app", "vendor", "site"))

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

# A short password protects nothing once the file is copied; 16 is the floor.
PASSWORD_MIN = 16


def main() -> int:
    """Ask for the password, create both files, and print the key id."""
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    priv_path, pub_path = (os.path.abspath(p) for p in sys.argv[1:3])
    for path in (priv_path, pub_path):
        if os.path.exists(path):
            print(f"{path} already exists; not overwritten.", file=sys.stderr)
            return 1
    password = getpass.getpass("Password for the private key: ")
    if len(password) < PASSWORD_MIN:
        print(f"Use at least {PASSWORD_MIN} characters.", file=sys.stderr)
        return 1
    if getpass.getpass("Same password again: ") != password:
        print("The passwords did not match.", file=sys.stderr)
        return 1
    key = Ed25519PrivateKey.generate()
    key_id = os.urandom(8)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password.encode("utf-8")),
    ).decode("ascii")
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    key_hex = key_id[::-1].hex().upper()
    # O_EXCL: never replace a key file that appeared since the check above.
    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump({"format": "appgate-toolkit-release-key-1", "key_id": key_id.hex(), "encrypted_pem": pem}, fh)
    with open(pub_path, "x", encoding="utf-8", newline="\n") as fh:
        fh.write(f"untrusted comment: minisign public key {key_hex}\n")
        fh.write(base64.b64encode(b"Ed" + key_id + pub).decode("ascii") + "\n")
    print(f"Private key (keep secret, back up offline): {priv_path}")
    print(f"Public key (commit as app/core/release-signing.pub): {pub_path}")
    print(f"Key id: {key_hex}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
