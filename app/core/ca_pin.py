"""Controller CA file check. Not a download.

The operator copies the CA off the appliance and drops it in certs/.
The file name is the host string used in the login URL. FQDN and IP are
separate files. Several collectives means several files in that folder.
"""
from __future__ import annotations

import atexit
import os
import re
import ssl

from config import CA_DIRNAME
from core.fileperm import FilePermError, create_private_dir, ensure_private_dir, reject_loose
from core.utils import REPO_ROOT

_seen_safe = {}
_converted_pems = []


class CaPinError(RuntimeError):
    """No usable CA file for this host. Do not send credentials."""

    def __init__(self, message: str, *, fatal: bool = False, permission: bool = False) -> None:
        """fatal=True stops the FQDN/IP fallback. A missing file is not fatal.

        permission=True: the file or folder is open to other users (a wrapped
        FilePermError). The E06 hint reads this flag rather than matching words
        in the message, so rewording a message cannot change the advice.
        """
        super().__init__(message)
        self.fatal = fatal
        self.permission = permission


def _safe_host(host: str) -> str:
    """File name only. Slashes must not escape certs/."""
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", host)[:80] or "controller"
    prior = _seen_safe.get(safe)
    if prior is not None and prior != host:
        raise CaPinError(
            f"CA file name {safe}.pem already used for {prior}, not {host}.",
            fatal=True,
        )
    _seen_safe[safe] = host
    return safe


def ca_candidates(host: str) -> list:
    """AppGate export is AppGate_SDP_<host>_CA.cer. Short names still work."""
    folder = os.path.join(REPO_ROOT, CA_DIRNAME)
    safe = _safe_host(host)
    names = [
        f"AppGate_SDP_{safe}_CA.cer",
        f"AppGate_SDP_{safe}_CA.pem",
        safe + ".cer",
        safe + ".pem",
    ]
    found = []
    if os.path.isdir(folder):
        have = {item.lower(): item for item in os.listdir(folder)}
        for name in names:
            hit = have.get(name.lower())
            if hit:
                found.append(os.path.join(folder, hit))
    return found or [os.path.join(folder, names[0])]


def _ensure_dir(path: str) -> None:
    """Create certs/ so only this user can write it: nobody else may drop a PEM in beside yours.

    A new folder is made private on every Python (older Windows builds ignore
    the 0700 mode). An existing one is not tightened here: if others could
    write it, a CA file may already have been planted, so login's CA check
    must still refuse it (E06). Writers only: the CA files are public.
    """
    folder = os.path.dirname(path)
    try:
        create_private_dir(folder, readers=False)
    except FilePermError as exc:
        raise CaPinError(str(exc), fatal=True, permission=True) from exc


def _reject_loose(path: str, *, directory: bool = False) -> None:
    """Check a CA file or certs/ folder for other writers (core.fileperm).

    The CA path keeps its own error, fatal, so the FQDN/IP fallback stops as
    before instead of trying the next address with a CA file nobody can trust.
    """
    try:
        reject_loose(path, directory=directory)
    except FilePermError as exc:
        raise CaPinError(str(exc), fatal=True, permission=True) from exc


def _require_ca(path: str, pem: str) -> None:
    """A leaf is not a trust anchor. Weak keys or a private key must not become verify=."""
    if "PRIVATE KEY" in pem:
        raise CaPinError(
            f"{path} contains a private key. Export the CA certificate only.",
            fatal=True,
        )
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
    except ImportError as exc:
        raise CaPinError(
            f"Cannot validate {path}. Install cryptography before login.",
            fatal=True,
        ) from exc

    cert = x509.load_pem_x509_certificate(pem.encode("utf-8"))
    try:
        ext = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    except x509.ExtensionNotFound as exc:
        raise CaPinError(f"{path} is not a CA certificate.", fatal=True) from exc
    if not ext.value.ca:
        raise CaPinError(f"{path} is not a CA certificate.", fatal=True)
    try:
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage)
    except x509.ExtensionNotFound:
        usage = None
    if usage is not None and not usage.value.key_cert_sign:
        raise CaPinError(f"{path} CA key cannot sign certificates.", fatal=True)
    sig = cert.signature_hash_algorithm
    if sig is None or sig.name.lower() in ("md5", "sha1"):
        raise CaPinError(f"{path} CA signature is MD5 or SHA-1.", fatal=True)
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        if pub.key_size < 3072:
            raise CaPinError(f"{path} CA RSA key is below 3072 bits.", fatal=True)
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        if pub.key_size < 384:
            raise CaPinError(f"{path} CA EC key is below P-384.", fatal=True)
    else:
        raise CaPinError(f"{path} CA key must be RSA-3072 or ECDSA P-384 or stronger.", fatal=True)


def _parse_pem(path: str, text: str) -> None:
    """Reject a file that is not a certificate before any password is sent."""
    chunks = text.split("-----END CERTIFICATE-----")
    found = 0
    for chunk in chunks:
        if "BEGIN CERTIFICATE" not in chunk:
            continue
        body = chunk.split("BEGIN CERTIFICATE-----", 1)[-1]
        pem = "-----BEGIN CERTIFICATE-----" + body + "-----END CERTIFICATE-----\n"
        try:
            ssl.PEM_cert_to_DER_cert(pem)
        except ssl.SSLError as exc:
            raise CaPinError(f"{path} is not a valid certificate: {exc}", fatal=True) from exc
        _require_ca(path, pem)
        found += 1
    if not found:
        raise CaPinError(
            f"{path} has no PEM certificate. Export the Controller CA, not a key or a leaf-only note.",
            fatal=True,
        )


def _as_verify_pem(path: str, raw: bytes) -> str:
    """requests verify= needs PEM. A DER .cer is converted under certs/.converted, not the default temp directory."""
    # print(f"DEBUG ca: verify path={path!r} der={b'BEGIN CERTIFICATE' not in raw}")
    if b"BEGIN CERTIFICATE" in raw:
        text = raw.decode("utf-8", errors="replace")
        _parse_pem(path, text)
        return path
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
    except ImportError as exc:
        raise CaPinError(
            f"Cannot validate {path}. Install cryptography before login.",
            fatal=True,
        ) from exc
    try:
        cert = x509.load_der_x509_certificate(raw)
    except ValueError as exc:
        raise CaPinError(f"{path} is not a PEM or DER certificate.", fatal=True) from exc
    pem = cert.public_bytes(Encoding.PEM).decode("ascii")
    _require_ca(path, pem)
    return _write_converted_pem(path, pem)


def _write_converted_pem(source: str, pem: str) -> str:
    """Keep the converted trust file under certs/, not the default temp directory."""
    # print(f"DEBUG ca: convert source={source!r}")
    folder = os.path.join(REPO_ROOT, CA_DIRNAME, ".converted")
    # Private before the PEM is written: on Windows the file takes the folder's ACL.
    try:
        ensure_private_dir(folder, readers=False)
    except FilePermError as exc:
        raise CaPinError(str(exc), fatal=True, permission=True) from exc
    _reject_loose(folder, directory=True)
    name = os.path.basename(source) + ".pem"
    dest = os.path.join(folder, name)
    # Registered for the exit cleanup before anything can raise: a failed
    # permission check below used to leave the converted file in certs/.converted.
    _converted_pems.append(dest)
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, pem.encode("ascii"))
    finally:
        os.close(fd)
    if os.name == "posix":
        os.chmod(dest, 0o600)
    _reject_loose(dest)
    return dest


def install_ca_file(host: str, source: str) -> str:
    """Copy an exported Controller CA into certs/ under the name login looks for. Returns the new path.

    Menu C offers this so an operator does not have to learn the file naming.
    The source is checked with the same rules login uses (a real CA, RSA 3072+
    or P-384+, no private key, not MD5/SHA-1) before anything is written, so a
    leaf or a key file is refused here instead of at the next login. The bytes
    are copied unchanged (PEM or DER both work at login). An existing file for
    this host is not overwritten.
    """
    from core.fileperm import restrict_to_owner

    with open(source, "rb") as fh:
        raw = fh.read(1024 * 1024)
    # Whole-file check, same as require_ca_file: the per-certificate checks below
    # only see certificate blocks, so a bundle with a key block would pass them.
    if b"PRIVATE KEY" in raw:
        raise CaPinError(f"{source} contains a private key. Export the CA certificate only.", fatal=True)
    if b"BEGIN CERTIFICATE" in raw:
        _parse_pem(source, raw.decode("utf-8", errors="replace"))
    else:
        try:
            from cryptography import x509
            from cryptography.hazmat.primitives.serialization import Encoding
        except ImportError as exc:
            raise CaPinError(f"Cannot validate {source}. Install cryptography first.", fatal=True) from exc
        try:
            cert = x509.load_der_x509_certificate(raw)
        except ValueError as exc:
            raise CaPinError(f"{source} is not a PEM or DER certificate.", fatal=True) from exc
        _require_ca(source, cert.public_bytes(Encoding.PEM).decode("ascii"))
    dest = os.path.join(REPO_ROOT, CA_DIRNAME, f"AppGate_SDP_{_safe_host(host)}_CA.cer")
    _ensure_dir(dest)  # creates certs/ (0700) from the file path
    if os.path.exists(dest):
        raise CaPinError(f"{dest} already exists. Remove it first to replace it.", fatal=True)
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, raw)
    finally:
        os.close(fd)
    # Writers matter for a trust anchor: login refuses a CA file others can change.
    restrict_to_owner(dest)
    # print(f"DEBUG ca: installed {dest} from {source}")
    return dest


def release_converted_cas() -> None:
    """Drop converted PEMs when this process ends. They are not a second trust store."""
    while _converted_pems:
        path = _converted_pems.pop()
        try:
            os.remove(path)
        except OSError:
            pass


atexit.register(release_converted_cas)


def require_ca_file(host: str) -> str:
    """Return a PEM path for verify=. Never fetches a CA to pin it."""
    folder = os.path.join(REPO_ROOT, CA_DIRNAME)
    _ensure_dir(os.path.join(folder, "x"))
    _reject_loose(folder, directory=True)
    parent = os.path.dirname(folder)
    if parent and parent != folder:
        _reject_loose(parent, directory=True)
    paths = ca_candidates(host)
    path = next((item for item in paths if os.path.isfile(item)), "")
    if not path:
        raise CaPinError(
            f"No CA file for {host}. Put the root CA of the certificate the Controller presents on its admin port (the Appgate SDP CA with AppGate's default admin certificate) at {paths[0]}."
        )
    _reject_loose(path)
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        raise CaPinError(f"Could not read CA file {path}: {exc}", fatal=True) from exc
    if b"PRIVATE KEY" in raw:
        raise CaPinError(
            f"{path} contains a private key. Export the CA certificate only.",
            fatal=True,
        )
    return _as_verify_pem(path, raw)
