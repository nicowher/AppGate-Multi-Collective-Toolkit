"""Controller API trust the way sdpctl does it: the system certificate pool plus the configured CA.

Ported from appgate/sdpctl (MIT License, Copyright (c) AppGate Cybersecurity,
Inc; full notice in THIRD_PARTY_NOTICES.md):
- http_transport_context: httpTransport in pkg/factory/http.go
- read_pem_file: ReadPemFile in pkg/configuration/configuration.go
- certificate_details: CertificateDetails in pkg/configuration/configuration.go

Why: sdpctl reaches a Controller whose admin port is re-signed by a TLS
inspection device (or carries a site-PKI certificate) because it trusts every
root in the operating system's store, not only the CA it was given. The
toolkit pins one CA file per Controller instead; API_TRUST_SYSTEM_STORE turns
this sdpctl behaviour on, off by default. Differences kept from the toolkit:
the hostname is always checked, and with CNSA_STRICT the context keeps the
CNSA-only ciphers (TLS 1.2, AES-256-GCM, P-384).
"""
import os
import ssl
from typing import Any, Optional


def read_pem_file(path: str) -> Any:
    """Parse the certificate in a CA file: the first PEM block, else the bytes as DER (sdpctl ReadPemFile).

    Raises ValueError with sdpctl's wording when the path is missing, a
    folder, unreadable, or not a certificate.
    """
    from cryptography import x509

    if not os.path.exists(path):
        raise ValueError(f"Path {path} does not exist")
    if os.path.isdir(path):
        raise ValueError(f"path {path} is a directory, not a file")
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise ValueError(f"not a file {path} {exc}") from exc
    # pem.Decode: the first PEM block if there is one, otherwise the raw bytes.
    begin = data.find(b"-----BEGIN")
    if begin >= 0:
        end_marker = data.find(b"-----END", begin)
        stop = data.find(b"-----", end_marker + 8) + 5 if end_marker >= 0 else len(data)
        try:
            return x509.load_pem_x509_certificate(data[begin:stop])
        except ValueError as exc:
            raise ValueError(f"failed to parse certificate: {exc}") from exc
    try:
        return x509.load_der_x509_certificate(data)
    except ValueError as exc:
        raise ValueError(f"failed to parse certificate: {exc}") from exc


def _cn(name: Any) -> str:
    """The first common name of an x509 Name, or ""."""
    from cryptography.x509.oid import NameOID

    values = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(values[0].value) if values else ""


def _thumbprint(digest: bytes) -> str:
    """Upper-case hex bytes joined by colons, as sdpctl prints them."""
    return ":".join(f"{b:02X}" for b in digest)


def certificate_details(cert: Any) -> str:
    """Subject, issuer, serial, validity and SHA-1 / SHA-256 thumbprints (sdpctl CertificateDetails).

    Printed when a CA file is imported in menu C, so the operator can compare
    it with the CA shown in the Admin UI or the site PKI before trusting it.
    """
    import hashlib

    from cryptography.hazmat.primitives.serialization import Encoding

    raw = cert.public_bytes(Encoding.DER)
    lines = []
    subject, issuer = _cn(cert.subject), _cn(cert.issuer)
    if subject:
        lines.append(f"[Subject]\n\t{subject}")
    if issuer:
        lines.append(f"[Issuer]\n\t{issuer}")
    if cert.serial_number is not None:
        lines.append(f"[Serial Number]\n\t{cert.serial_number}")
    before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
    after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    lines.append(f"[Not Before]\n\t{before}")
    lines.append(f"[Not After]\n\t{after}")
    lines.append(f"[Thumbprint SHA-1]\n\t{_thumbprint(hashlib.sha1(raw).digest())}")
    lines.append(f"[Thumbprint SHA-256]\n\t{_thumbprint(hashlib.sha256(raw).digest())}")
    return "\n".join(lines) + "\n"


def http_transport_context(ca_path: Optional[str], insecure: bool, base: Optional[ssl.SSLContext] = None) -> ssl.SSLContext:
    """The TLS context for one Controller: system roots plus the CA file, or no checks if insecure (sdpctl httpTransport).

    sdpctl: rootCAs = SystemCertPool() (an empty pool if that fails), then the
    configured PEM is added, and InsecureSkipVerify follows its insecure flag.
    Here: load_default_certs() (the Windows store, or the OpenSSL system bundle
    on Linux), then every certificate in the certs/ file, and INSECURE_API as
    the insecure flag. base is the toolkit's CNSA context when CNSA_STRICT is
    on; otherwise Python's default client context (TLS 1.2 or later).
    """
    ctx = base if base is not None else ssl.create_default_context()
    if base is None:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    try:
        ctx.load_default_certs()
    except (ssl.SSLError, OSError):
        # SystemCertPool failed: sdpctl goes on with an empty pool, so the CA file alone decides.
        pass
    if ca_path:
        ctx.load_verify_locations(cafile=ca_path)
    return ctx
