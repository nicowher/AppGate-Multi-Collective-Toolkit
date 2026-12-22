"""Release signature and checksum checks for the toolkit updater (menu U in a release zip).

Every release publishes SHA256SUMS (one "<sha256>  <file name>" line per zip)
and SHA256SUMS.minisig, a minisign signature made with the maintainer's
private key. The toolkit ships the matching public key, so a zip is trusted
only when both hold:

  1. SHA256SUMS.minisig verifies against the shipped public key, and
  2. the zip's SHA-256 is the one SHA256SUMS lists for its file name.

A changed zip fails step 2, a changed SHA256SUMS fails step 1, and a forged
pair fails step 1 unless the private key was stolen. The minisign format is
used so the same files can also be checked by hand with the minisign tool
(minisign -Vm SHA256SUMS -p <public key file>). Only the prehashed "ED"
signatures are accepted: the legacy "Ed" form signs the raw file and is not
what minisign writes by default.

Verification uses the bundled cryptography package (Ed25519) and hashlib
(BLAKE2b-512), so no new package is needed.
"""
import base64
import hashlib
import os
import re
from typing import Dict, Tuple

# The public key the release zips are checked against. Generated once by
# release/make_signing_key.py; the private key never leaves the maintainer.
RELEASE_PUBLIC_KEY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "release-signing.pub")

# minisign algorithm tags: "Ed" for a public key, "ED" for a prehashed signature.
_PK_ALG = b"Ed"
_SIG_ALG_PREHASHED = b"ED"
_SIG_ALG_LEGACY = b"Ed"
# A SHA256SUMS file is a few lines; anything this large is not one.
_SUMS_MAX_BYTES = 64 * 1024
_SUMS_LINE = re.compile(r"^([0-9a-fA-F]{64}) [ *]?(\S(?:.*\S)?)$")


class UpdateVerifyError(Exception):
    """A release file failed a signature or checksum check. Nothing from it may be used."""


def _b64(text: str, what: str) -> bytes:
    """Decode one base64 line, naming the file part when it is not valid base64."""
    try:
        return base64.b64decode(text.strip(), validate=True)
    except (ValueError, TypeError):
        raise UpdateVerifyError(f"{what} is not valid base64") from None


def parse_public_key(text: str) -> Tuple[bytes, bytes]:
    """(key id, 32-byte Ed25519 key) from a minisign public key file or its base64 line alone."""
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    if lines and lines[0].startswith("untrusted comment:"):
        lines = lines[1:]
    if len(lines) != 1:
        raise UpdateVerifyError("the release public key file must hold one key")
    raw = _b64(lines[0], "the release public key")
    if len(raw) != 42 or raw[:2] != _PK_ALG:
        raise UpdateVerifyError("the release public key is not a minisign Ed25519 key")
    return raw[2:10], raw[10:]


def load_release_public_key(path: str = RELEASE_PUBLIC_KEY_FILE) -> Tuple[bytes, bytes]:
    """The shipped public key. Missing means this build cannot check updates: refuse, never skip the check."""
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read(4096)
    except FileNotFoundError:
        raise UpdateVerifyError(
            "this build has no release signing key, so it cannot check an update; install the new release by hand"
        ) from None
    except OSError as exc:
        raise UpdateVerifyError(f"could not read the release signing key ({exc})") from None
    return parse_public_key(text)


def verify_minisig(data: bytes, sig_text: str, public_key: Tuple[bytes, bytes]) -> str:
    """Check a minisign signature of data. Returns the trusted comment; raises UpdateVerifyError on any doubt.

    Both signatures are checked: the one over BLAKE2b-512(data), and the
    global one over that signature plus the trusted comment, so the comment
    (which names the release) cannot be swapped either.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    key_id, key_bytes = public_key
    lines = (sig_text or "").splitlines()
    if len(lines) < 4 or not lines[0].startswith("untrusted comment:") \
            or not lines[2].startswith("trusted comment: "):
        raise UpdateVerifyError("the signature file is not in minisign format")
    sig_raw = _b64(lines[1], "the signature")
    if len(sig_raw) != 74:
        raise UpdateVerifyError("the signature has the wrong length")
    alg, sig_key_id, sig = sig_raw[:2], sig_raw[2:10], sig_raw[10:]
    if alg == _SIG_ALG_LEGACY:
        raise UpdateVerifyError("the signature is the legacy minisign form; sign with the prehashed form")
    if alg != _SIG_ALG_PREHASHED:
        raise UpdateVerifyError("the signature is not a minisign Ed25519 signature")
    if sig_key_id != key_id:
        raise UpdateVerifyError("the signature was made with a different key than this toolkit trusts")
    trusted_comment = lines[2][len("trusted comment: "):]
    global_sig = _b64(lines[3], "the trusted comment signature")
    if len(global_sig) != 64:
        raise UpdateVerifyError("the trusted comment signature has the wrong length")
    pub = Ed25519PublicKey.from_public_bytes(key_bytes)
    digest = hashlib.blake2b(data, digest_size=64).digest()
    try:
        pub.verify(sig, digest)
        pub.verify(global_sig, sig + trusted_comment.encode("utf-8"))
    except InvalidSignature:
        raise UpdateVerifyError("the signature does not match (the file was changed or not signed by this key)") from None
    # print(f"DEBUG update: signature ok, trusted comment {trusted_comment[:60]!r}")
    return trusted_comment


def parse_sums(data: bytes) -> Dict[str, str]:
    """File name -> lower-case SHA-256 from a SHA256SUMS file (sha256sum format). A bad line refuses the file."""
    if len(data) > _SUMS_MAX_BYTES:
        raise UpdateVerifyError("SHA256SUMS is too large to be a checksum list")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise UpdateVerifyError("SHA256SUMS is not UTF-8 text") from None
    sums: Dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        m = _SUMS_LINE.match(line.strip())
        if not m or "/" in m.group(2) or "\\" in m.group(2):
            raise UpdateVerifyError("SHA256SUMS has a line that is not '<sha256>  <file name>'")
        name = m.group(2)
        if name in sums:
            raise UpdateVerifyError(f"SHA256SUMS lists {name} twice")
        sums[name] = m.group(1).lower()
    if not sums:
        raise UpdateVerifyError("SHA256SUMS is empty")
    return sums


def file_sha256(path: str) -> str:
    """SHA-256 of a file, read in blocks so a large zip is not loaded at once."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def verify_release_zip(zip_path: str, sums_bytes: bytes, sig_text: str, zip_name: str = "",
                       public_key: Tuple[bytes, bytes] = None) -> str:
    """Signature first, then the zip's checksum. Returns the trusted comment. Raises UpdateVerifyError.

    zip_name: the name SHA256SUMS lists (the release asset name); defaults to
    the file's own name, so a renamed download must be named as published.
    """
    key = public_key or load_release_public_key()
    comment = verify_minisig(sums_bytes, sig_text, key)
    sums = parse_sums(sums_bytes)
    name = zip_name or os.path.basename(zip_path)
    want = sums.get(name)
    if not want:
        raise UpdateVerifyError(f"SHA256SUMS does not list {name}")
    got = file_sha256(zip_path)
    if got != want:
        raise UpdateVerifyError(f"{name} does not match its signed checksum (it was changed or damaged)")
    return comment
