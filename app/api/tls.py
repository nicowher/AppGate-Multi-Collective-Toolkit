"""Controller HTTPS: the CNSA-only TLS session, the DEBUG request timer, and the INSECURE_API switch.

Split out of api/appgate.py so the TLS rules (TLS 1.2+, AES-256-GCM-SHA384,
P-384, one context per pinned CA) sit in one module, apart from the API calls.
Every Controller request goes through _http().
"""
import ssl
import sys
import threading
import time
from typing import Any, Dict

from core.utils import cnsa_strict
from core.vendor import ensure_package

try:
    import requests
except (ImportError, OSError) as _first_error:
    # The first error names the real problem (a refused or missing file);
    # ensure_package stops with E15 and that cause when it still cannot load.
    ensure_package("requests", "requests", cause=_first_error)
    import requests


_CNSA_TLS_CIPHERS = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384"


# One CNSA-only session per thread. requests does not promise a Session is
# safe to share between threads, and menu 5 makes API calls from its SSH
# worker threads (key strip), so each thread gets its own. Cost: one TLS
# handshake per worker thread that calls the API.
_cnsa_local = threading.local()


_cnsa_contexts: Dict[Any, ssl.SSLContext] = {}


def trust_system_store() -> bool:
    """API_TRUST_SYSTEM_STORE, read from config each call (a config.py without it means off)."""
    import config as _config

    return bool(getattr(_config, "API_TRUST_SYSTEM_STORE", False))


def _cnsa_context_for(verify: Any) -> ssl.SSLContext:
    """One context per CA file (and mode), so each Controller trusts only its own CA.

    urllib3 loads the verify file into the context it is given. A single shared
    context would collect every Controller's CA, and collective 1's CA would then
    be trusted for collective 2. The pool key includes the context, so each CA
    also gets its own connection pool. With API_TRUST_SYSTEM_STORE on, the
    context is built the way sdpctl builds it (api.sdpctl_trust: the system
    roots plus the CA file), on the CNSA context when CNSA_STRICT is on.
    """
    strict, system = cnsa_strict(), trust_system_store()
    key = (verify if isinstance(verify, str) else bool(verify), strict, system)
    ctx = _cnsa_contexts.get(key)
    if ctx is None:
        verify_off = key[0] is False
        if system:
            from api.sdpctl_trust import http_transport_context

            ctx = http_transport_context(verify if isinstance(verify, str) else None, verify_off,
                                         base=_cnsa_context(verify_off=verify_off) if strict else None)
        else:
            ctx = _cnsa_context(verify_off=verify_off)
            if isinstance(verify, str):
                ctx.load_verify_locations(cafile=verify)
        _cnsa_contexts[key] = ctx
        # print(f"DEBUG tls: context strict={strict} system={system} ca_file={isinstance(verify, str)}")
    return ctx


def _cnsa_context(verify_off: bool = False) -> ssl.SSLContext:
    """TLS 1.2 with ECDHE AES-256-GCM-SHA384 on P-384 only.

    TLS 1.3 is turned off because Python cannot limit its cipher list, and
    OpenSSL would also offer AES-128-GCM and ChaCha20 there. PROTOCOL_TLS_CLIENT
    loads no system CAs: the hand-placed Controller CA is still the only trust.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    # SECLEVEL=3 makes OpenSSL refuse an RSA server key under 3072 bits. A P-256
    # server certificate still passes this check; the cipher and curve are P-384.
    ctx.set_ciphers(_CNSA_TLS_CIPHERS + ":@SECLEVEL=3")
    ctx.set_ecdh_curve("secp384r1")
    # Same certificate checks as the normal (urllib3) path, so strict is never laxer.
    ctx.verify_flags |= getattr(ssl, "VERIFY_X509_STRICT", 0) | getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
    if verify_off:
        # Only reached with verify=False, which _verify() returns only for INSECURE_API.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


class _CnsaAdapter(requests.adapters.HTTPAdapter):
    """Every HTTPS connection in this session uses the CNSA context for its own CA file."""

    def build_connection_pool_key_attributes(self, request, verify, cert=None):
        """Give each request the context for its own CA file, so the pool key (and the trust) differ per Controller."""
        host_params, pool_kwargs = super().build_connection_pool_key_attributes(request, verify, cert)
        pool_kwargs["ssl_context"] = _cnsa_context_for(verify)
        return host_params, pool_kwargs


def _cnsa_tls_refused(exc: BaseException) -> bool:
    """True when CNSA_STRICT is on and the failure is a handshake mismatch, not a trust problem."""
    text = str(exc).lower()
    return cnsa_strict() and any(
        word in text for word in ("handshake failure", "no shared cipher", "unsupported protocol",
                                  "wrong version number", "no ciphers available", "sslv3 alert",
                                  "key too small", "key too weak", "ca md too weak")
    )


class _DebugHttp:
    """DEBUG wrapper: one line per Controller request (method, path, status, time).

    Only the URL path is printed: never the query values, body, headers or
    token. Used for every call so a failed step shows exactly which request it
    sent and what came back.
    """

    def __init__(self, inner) -> None:
        """inner is the requests module or the CNSA session."""
        self._inner = inner

    def _call(self, method: str, url: str, **kwargs):
        """Time one request and print its line, also when it raises."""
        from urllib.parse import urlsplit

        path = urlsplit(url).path
        started = time.monotonic()
        try:
            response = getattr(self._inner, method)(url, **kwargs)
        except Exception as exc:
            ms = (time.monotonic() - started) * 1000
            print(f"      DEBUG api {method.upper()} {path} -> {type(exc).__name__} ({ms:.0f} ms)", file=sys.stderr)
            raise
        ms = (time.monotonic() - started) * 1000
        print(f"      DEBUG api {method.upper()} {path} -> {response.status_code} ({ms:.0f} ms)", file=sys.stderr)
        return response

    def get(self, url, **kwargs):
        """GET through the wrapper."""
        return self._call("get", url, **kwargs)

    def post(self, url, **kwargs):
        """POST through the wrapper."""
        return self._call("post", url, **kwargs)

    def put(self, url, **kwargs):
        """PUT through the wrapper."""
        return self._call("put", url, **kwargs)

    def delete(self, url, **kwargs):
        """DELETE through the wrapper."""
        return self._call("delete", url, **kwargs)


def _http():
    """requests itself, or a CNSA-only session when CNSA_STRICT is on. Read per call so menu S applies at once.

    With DEBUG, the choice is wrapped so every request prints one line.
    """
    import config as _config

    inner = _http_inner()
    return _DebugHttp(inner) if getattr(_config, "DEBUG", False) else inner


def _http_inner():
    """The plain transport: requests, or this thread's session with the toolkit's own TLS contexts.

    Plain requests trusts only its own CA bundle (certifi), never the
    operating system's store, so API_TRUST_SYSTEM_STORE also uses the session.
    """
    # A config.py from before this setting gets the strict default too.
    if not cnsa_strict() and not trust_system_store():
        return requests
    session = getattr(_cnsa_local, "session", None)
    if session is None:
        session = requests.Session()
        session.trust_env = False  # no proxy or CA bundle from the environment
        session.mount("https://", _CnsaAdapter())
        _cnsa_local.session = session
        # print(f"DEBUG cnsa: TLS session created for thread {threading.current_thread().name}")
    return session


def _disable_tls_verify() -> None:
    """INSECURE_API only. Hides urllib3 noise when verify is off."""
    from requests.packages.urllib3.exceptions import InsecureRequestWarning
    requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

