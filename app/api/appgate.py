"""AppGate admin API: login, list appliances, snmpd.conf PUT.

Inventory *shape* (Target, health, exclude) lives in ``core/inventory.py``; the
appliance-list calls are the ``api/inventory.py`` mixin, and the TLS session is
``api/tls.py``. This file only talks HTTP.

One AppGateClient per collective (own bearer token) so a token from site A
is never sent to site B (403 / wrong collective).

    1  login() — production pins the Controller CA before the password is sent.
        FQDN first; agip only when the name does not connect. Never fall back
        on 401/403 (that is auth, not DNS). Only INSECURE_API skips the pin.
        LAB_MODE does not.
   2  list_targets() — Controller inventory is source of truth; status endpoint
      is 6.3+ /appliances/status (not removed /stats/appliances).
   3  ensure_engine_id_type3() — type-3 MAC engine IDs are stable for ESXi USM.
   6  push_snmp_config (every user, view, system and extra line) — full appliance PUT because
      cz-configd owns /etc/snmp/snmpd.conf; SSH edits get overwritten.

Why no exactEngineID: cz-configd has truncated type-3 IDs and broken localization.
SNMP: GET full appliance, change only snmpd.conf, PUT the same document.
Site object → UUID (never stripped). tcpPort is never added. Unknown GET
top-level keys are preserved on PUT (DEBUG lists them). Portal PUT may 422
if the API user lacks Client Profile View (`portal.profiles[]`). Any other
field diff refuses the PUT and dumps GET/PUT when DEBUG.
"""
from core.utils import cnsa_strict
from core.vendor import ensure_package

try:
    import requests
except (ImportError, OSError) as _first_error:
    # The first error names the real problem (a refused or missing file);
    # ensure_package stops with E15 and that cause when it still cannot load.
    ensure_package("requests", "requests", cause=_first_error)
    import requests

from config import (
    API_TIMEOUT,
    APPGATE_ADMIN_PORT,
    APPGATE_ADMIN_PREFIX,
    APPGATE_API_VERSION,
    API_AUTH_FAIL_CODES,
    API_ERROR_BODY_PREVIEW,
    APPLIANCE_GET_REUSE_SEC,
    APPLIANCE_PUT_REUSE_SEC,
    DEBUG_BODY_PREVIEW,
    APPGATE_PROVIDER,
    DEBUG,
    LOGIN_BODY_PREVIEW,
    APPLIANCE_LIST_MAX,
    APPLIANCE_LIST_PAGE,
    STATUS_RIGHT_MIN_PEER,
    insecure_api_enabled,
)
import copy
import ipaddress
import atexit
import json
import os
import re
import socket
import ssl
import time
import sys
from typing import Any, Dict, List, Optional, Tuple

from core.ca_pin import CaPinError, ca_candidates, require_ca_file
from core.utils import peer_major, print_error
from core.reports import redact_preview
from core.docpath import doc_path_get, doc_path_keys, doc_path_set, is_missing


from .allow_sources import AllowSourcesMixin
from .common import _range_total, _strip_controls, _strip_display
from .errors import AppliancePutError
from .inventory import InventoryMixin
from .ntp import NtpMixin
from .snmp import SnmpMixin
from .tls import _cnsa_context_for, _cnsa_tls_refused, _disable_tls_verify, _http, trust_system_store

def _privilege_name(value: Any) -> str:
    """A privilege type or target name for comparing: no spaces, underscores or case.

    One rule for the rights check and the extra-rights list, so "Check
    Status", "CheckStatus" and "check_status" are the same right in both.
    """
    return str(value or "").replace(" ", "").replace("_", "").lower()


# Peer version per Controller address, for this process only (see _use_controller_api_version).
_PEER_VERSION_SEEN: Dict[str, str] = {}
# Identity-provider names per Controller address, for this process only.
_PROVIDERS_SEEN: Dict[str, list] = {}


if insecure_api_enabled():
    _disable_tls_verify()


def _copy_saved_path(src: Dict[str, Any], dest: Dict[str, Any], path: str) -> None:
    """Copy one saved slice onto the fresh GET. A field the saved copy did not have is removed.

    A saved key may itself contain a dot (snmpServer.snmpd.conf), so the path
    is resolved with core.docpath, the same rule the backup writer uses.
    Splitting at every dot once missed snmpd.conf: nothing was copied and the
    rollback still said "rolled back". Afterwards the field is read back, and a
    value that does not match the saved copy raises, so a rollback that did
    not restore the field is reported as failed, never as done.
    """
    keys = doc_path_keys(src, path)
    if keys is not None:
        doc_path_set(dest, keys, doc_path_get(src, path))
    else:
        # The field was not there before the change: take it out again.
        dest_keys = doc_path_keys(dest, path)
        if dest_keys is not None:
            parent = dest
            for key in dest_keys[:-1]:
                parent = parent[key]
            parent.pop(dest_keys[-1], None)
    before = doc_path_get(src, path)
    after = doc_path_get(dest, path)
    # print(f"DEBUG rollback: {path} restored={before == after or (is_missing(before) and is_missing(after))}")
    if not ((is_missing(before) and is_missing(after)) or (not is_missing(after) and before == after)):
        raise AppliancePutError(f"rollback could not restore {path}; the box keeps the changed value")


def _network_reason(exc: BaseException) -> str:
    """A plain reason for a Controller address that did not answer, instead of urllib3's text.

    The raw text (connection pool, object addresses, retry wording) read like a
    crash and pointed nowhere; it is kept for DEBUG only.
    """
    text = repr(exc)
    if "NameResolution" in text or "getaddrinfo" in text or "Name or service not known" in text:
        return "name does not resolve"
    if isinstance(exc, requests.exceptions.ConnectTimeout) or "ConnectTimeout" in text or "timed out" in text:
        return f"no answer on port {APPGATE_ADMIN_PORT} in {API_TIMEOUT} s"
    if "refused" in text.lower():
        return f"connection refused on port {APPGATE_ADMIN_PORT}"
    return f"could not connect ({type(exc).__name__})"


def _is_connect_failure(exc: BaseException) -> bool:
    """True when nothing answered (DNS, connect timeout, refused): later calls to that address would only wait again."""
    return isinstance(exc, (requests.exceptions.ConnectionError, requests.exceptions.ConnectTimeout)) and not \
        isinstance(exc, requests.exceptions.SSLError)


# Next step for a 403 at login: the password was right, so pointing at it (the
# 401 advice) sent operators to the wrong fix. Admin Roles come from Policies,
# and a Policy whose criteria name a different user gives this one nothing.
LOGIN_FORBIDDEN_HINT = (
    "The password was accepted. In the Admin UI, check the Policy that should give this account its Admin Role: "
    "its criteria must match this user name (for example user.username is <name>) on this identity provider, "
    "and the Admin Role must have the rights the tools need."
)


class ControllerTlsError(RuntimeError):
    """The Controller answered but its certificate could not be used; nothing was sent.

    code is the error code the caller prints (E06 for a CA that does not match
    the presented chain, E18 for a key below the floor), so a certificate
    problem is never reported as a login failure (E02) with a password hint.
    """

    def __init__(self, message: str, code: str, hint: str = "") -> None:
        """message is the reason; code E06 or E18; hint the next step."""
        super().__init__(message)
        self.code = code
        self.hint = hint


def _cert_key_too_weak(exc: Any) -> bool:
    """True when OpenSSL refused the Controller certificate's key size ("key too weak" / "key too small")."""
    text = str(exc).lower()
    return "key too weak" in text or "key too small" in text


def _cert_untrusted(exc: Any) -> bool:
    """True when the presented chain does not lead to the CA file (wrong CA, or a re-signing device in the path)."""
    text = str(exc).lower()
    return ("self-signed certificate in certificate chain" in text or "self signed certificate in certificate chain" in text
            or "unable to get local issuer certificate" in text or "unable to verify the first certificate" in text
            or "self-signed certificate" in text or "self signed certificate" in text)


def _name_of(name: Any) -> str:
    """The CN of an x509 Name, else its full text."""
    try:
        from cryptography.x509.oid import NameOID

        cns = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        if cns:
            return _strip_controls(str(cns[0].value))
    except Exception:  # noqa: BLE001 - any name is better than none
        pass
    return _strip_controls(name.rfc4514_string()) if hasattr(name, "rfc4514_string") else "?"


def _presented_certificate(host: str) -> Tuple[str, str]:
    """(subject CN, issuer CN) of the certificate the Controller presents on the admin port, or ("", "").

    Read with verification off, only to name it in an error: no request,
    password or token is sent, and the result is never trusted. It shows which
    CA really signed port APPGATE_ADMIN_PORT's certificate (a site PKI root, or
    a device in the path re-signing HTTPS) when the CA file does not match.
    """
    try:
        from cryptography import x509

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, APPGATE_ADMIN_PORT), timeout=API_TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
        if not der:
            return "", ""
        cert = x509.load_der_x509_certificate(der)
        return _name_of(cert.subject), _name_of(cert.issuer)
    except Exception:  # noqa: BLE001 - only used to name the cause; the error is reported anyway
        return "", ""


def _ca_file_subject(path: str) -> str:
    """The CN of the first certificate in a CA file (PEM or DER), or ""."""
    try:
        from cryptography import x509

        with open(path, "rb") as fh:
            data = fh.read()
        try:
            cert = x509.load_pem_x509_certificate(data)
        except ValueError:
            cert = x509.load_der_x509_certificate(data)
        return _name_of(cert.subject)
    except Exception:  # noqa: BLE001 - naming only
        return ""


def _cert_name_mismatch(exc: Any) -> bool:
    """True when a TLS failure is the certificate not listing the host name we dialed.

    That is not "unreachable" and not "untrusted CA": the Controller answered
    and its CA is trusted, but its certificate does not name this FQDN. Saying
    so points the operator at the certificate, not at the network.
    """
    text = str(exc).lower()
    return "hostname mismatch" in text or "doesn't match" in text or "not valid for" in text


# Top-level keys we already know. Unknown GET keys are still PUT unchanged;
# DEBUG lists them so a new 6.x field is visible without aborting the run.
APPLIANCE_GET_KNOWN_TOP = frozenset(
    {
        "id",
        "name",
        "notes",
        "tags",
        "created",
        "updated",
        "version",
        "hostname",
        "site",
        "networking",
        "adminInterface",
        "peerInterface",
        "clientInterface",
        "controller",
        "gateway",
        "logServer",
        "logForwarder",
        "connector",
        "portal",
        "metricsAggregator",
        "connectionBroker",
        "snmpServer",
        "ntp",
        "ntpServer",
        "ntpServers",
        "sshServer",
        "ping",
        "rsyslogDestinations",
        "healthcheckServer",
        "prometheusExporter",
        "customization",
        "customizations",
        "activated",
        "extraHostnames",
        "dnsServers",
        "hosts",
        # Seen on 6.x/7.x Controllers. Still sent back unchanged on PUT; listing them
        # only stops DEBUG from reporting them as unknown on every GET.
        "collectiveReplication",
        "hostnameAliases",
        "pendingCertificateRenewal",
        "readOnly",
        "siteName",
        "telemetryAggregator",
    }
)


def _log_unknown_appliance_keys(appliance: Dict[str, Any], where: str) -> None:
    """A new Controller field must be visible without stopping the run. Unknown keys are still sent back unchanged on PUT; DEBUG only lists them."""
    extra = sorted(str(k) for k in appliance if k not in APPLIANCE_GET_KNOWN_TOP)
    if extra:
        # print(f"DEBUG get-unknown: {where} extra={extra!r}")
        if DEBUG:
            print(
                f"      DEBUG {where}: unknown GET keys (preserved on PUT): {extra}",
                file=sys.stderr,
            )


def _redact_appliance_for_debug(obj: Any) -> Any:
    """Same secret list as replace backups. DEBUG dumps must not keep keys or tokens."""
    from core.reports import redact_for_backup

    return redact_for_backup(obj)


def _site_uuid_reshape(before: Any, after: Any) -> bool:
    """PUT must keep the same site UUID. Dropping the object is a different edit and is refused."""
    if not isinstance(before, dict):
        return False
    site_id = before.get("id") or before.get("siteId")
    return bool(site_id) and str(after) == str(site_id)


def _changed_paths(before: Any, after: Any, prefix: str = "") -> List[str]:
    """JSON-pointer-ish list of added/removed/changed paths. Lists compare as one node."""
    if before == after:
        return []
    diffs: List[str] = []
    if isinstance(before, dict) and isinstance(after, dict):
        for key in sorted(set(before) | set(after), key=str):
            path = f"{prefix}.{key}" if prefix else str(key)
            if key not in before:
                diffs.append(f"+{path}")
            elif key not in after:
                diffs.append(f"-{path}")
            else:
                diffs.extend(_changed_paths(before[key], after[key], path))
        return diffs
    if isinstance(before, list) and isinstance(after, list):
        if before != after:
            diffs.append(prefix or ".")
        return diffs
    diffs.append(prefix or ".")
    return diffs


def _path_allowed(item: str, allowed: tuple) -> bool:
    """A nested edit has to stay inside the allowed slice or a portal field can ride along."""
    path = item.lstrip("+-")
    for rule in allowed:
        if path == rule or path.startswith(rule + "."):
            return True
    return False


class AppGateClient(InventoryMixin, SnmpMixin, NtpMixin, AllowSourcesMixin):
    """One Controller session. Each collective gets its own client so a bearer token is never sent to another collective's Controller."""
    def __init__(
        self,
        fqdn: str,
        fallback_ip: str = "",
        api_version: Optional[str] = None,
        provider: str = APPGATE_PROVIDER,
    ) -> None:
        """FQDN first, IP only as a connect fallback. The login id comes from certs/.machine-id so the Controller sees one stable device per install."""
        # Prefer FQDN (Controller admin hostname). IP is only a connect fallback.
        self.fqdn = (fqdn or "").strip()
        self.fallback_ip = (fallback_ip or "").strip()
        self.endpoints = [h for h in (self.fqdn, self.fallback_ip) if h]
        # Set by a call that found nothing answering (see _identity_provider_names); login reads it.
        self._unreachable: Optional[BaseException] = None
        if not self.endpoints:
            raise ValueError("Controller FQDN or IP is required")
        self.agip = self.endpoints[0]
        self.api_version = api_version or APPGATE_API_VERSION
        self.provider = provider
        from core.utils import install_machine_id

        self.machine_id = install_machine_id()
        self._login_id_field = "machineId"
        self._version_learned = False
        self._appliance_match: Dict[str, str] = {}
        self._rollback: Dict[str, tuple] = {}
        self._logout_registered = False
        # Set at login from the reply's user.privileges (None until then, or when not listed).
        self.login_privileges: Optional[list] = None
        self.headers: Dict[str, str] = {
            "Accept": f"application/vnd.appgate.peer-v{self.api_version}+json",
            "Content-Type": "application/json",
        }
        self._set_endpoint(self.agip)
        self._ca_bundle = ""

    def _verify(self):
        """INSECURE_API skips verify. Otherwise the hand-placed CA file. Never the system store."""
        if insecure_api_enabled():
            return False
        if self._ca_bundle:
            return self._ca_bundle
        if trust_system_store():
            # No certs/ file: the system store is the trust (API_TRUST_SYSTEM_STORE, like sdpctl).
            return True
        raise CaPinError("Controller CA file was not loaded. Refusing to call the API.")

    def _set_endpoint(self, host: str) -> None:
        """Point base_url at one Controller address. A bare IPv6 address needs brackets in the URL."""
        self.agip = host
        h = host
        try:
            ipaddress.IPv6Address(host)
            h = f"[{host}]"
        except ValueError:
            pass
        self.base_url = f"https://{h}:{APPGATE_ADMIN_PORT}{APPGATE_ADMIN_PREFIX}"

    def _peer_from_payload(self, payload: Any) -> str:
        """peerVersion is the Accept number. A 7.x product string is peer 25 if that field is missing."""
        if not isinstance(payload, dict):
            return ""
        for key in ("peerVersion", "peer_version"):
            raw = payload.get(key)
            if raw not in (None, ""):
                major = str(raw).strip().split(".", 1)[0]
                # Only a plain number can go into the Accept header.
                if major.isascii() and major.isdigit() and len(major) <= 4:
                    return major
        product = str(payload.get("version") or "")
        if product.startswith("7"):
            return "25"
        return ""

    def _set_peer_version(self, version: str, note: str = "") -> None:
        """7.0 rejects a v24 Accept as a fake 403, so the header must match the probe.

        A value that is not a plain number is ignored: it would build an Accept
        header such as peer-vabc that no Controller answers.
        """
        major = str(version).strip().split(".", 1)[0]
        if not (major.isascii() and major.isdigit() and len(major) <= 4):
            # print(f"DEBUG version: ignored non-numeric peer version {version!r}")
            return
        self.api_version = major
        self.headers["Accept"] = f"application/vnd.appgate.peer-v{self.api_version}+json"
        self._version_learned = True
        if self.agip:
            _PEER_VERSION_SEEN[self.agip.lower()] = self.api_version
        print(f"      API version {self.api_version}{note}", file=sys.stderr)

    def _version_in_text(self, text: str) -> str:
        """406/403 bodies name the Accept the Controller will speak. Do not guess one.

        A body can list several versions; the highest is the one the Controller
        speaks best, so it is used (the first one listed is often the oldest).
        Numbers beyond 4 digits are not a peer version and are ignored.
        """
        names = [int(n) for n in re.findall(r"peer-v(\d{1,4})(?!\d)", text or "")]
        # print(f"DEBUG version text: names={names!r}")
        return str(max(names)) if names else ""

    def _use_controller_api_version(self) -> Optional[BaseException]:
        """GET /admin/version has no auth. A version already learned this session is reused.

        AppGate documents application/json for this endpoint, so it is tried first,
        then the vendor header this client speaks. Some Controllers answer 406 and
        name the peer version in the body; the whole body is searched for it. The
        result is kept per Controller for this process only, so later menus make
        no version request at all.
        """
        cached = _PEER_VERSION_SEEN.get(self.agip.lower())
        if cached:
            # print(f"DEBUG version: reuse {cached} for {self.agip}")
            self._set_peer_version(cached, note=" (learned earlier this session)")
            return None
        accepts = (
            "application/json",
            self.headers.get("Accept") or "application/json",
            "*/*",
        )
        seen = []
        last = ""
        for accept in accepts:
            if accept in seen:
                continue
            seen.append(accept)
            try:
                response = _http().get(
                    f"{self.base_url}/version",
                    headers={"Accept": accept},
                    verify=self._verify(),
                    timeout=API_TIMEOUT,
                    allow_redirects=False,
                )
            except requests.exceptions.RequestException as exc:
                if DEBUG:
                    print(f"      DEBUG version GET failed accept={accept!r} err={exc}", file=sys.stderr)
                if _is_connect_failure(exc):
                    # Nothing answered: another Accept header cannot help. This used to
                    # wait API_TIMEOUT three times here, then twice more in login.
                    return exc
                # A certificate that does not name this host gets a short reason, not the urllib3 chain.
                last = "the certificate does not list this name" if _cert_name_mismatch(exc) else type(exc).__name__
                continue
            full_body = response.text or ""
            body = full_body[:LOGIN_BODY_PREVIEW]
            if DEBUG:
                # The snippet shows why a 406 came back; it is redacted and has no secrets.
                snippet = _strip_controls(redact_preview(full_body, DEBUG_BODY_PREVIEW)) if response.status_code != 200 else ""
                print(
                    f"      DEBUG version GET status={response.status_code} accept={accept!r}"
                    + (f" body={snippet!r}" if snippet else ""),
                    file=sys.stderr,
                )
            # print(f"DEBUG version probe: status={response.status_code} accept={accept}")
            named = self._version_in_text(full_body)
            if named:
                self._set_peer_version(named)
                return None
            if response.status_code != 200:
                last = f"HTTP {response.status_code} body={body!r}"
                continue
            try:
                payload = response.json()
            except ValueError:
                last = "non-JSON"
                continue
            version = self._peer_from_payload(payload)
            if version:
                self._set_peer_version(version)
                return None
            last = f"no peerVersion keys={sorted(payload) if isinstance(payload, dict) else type(payload).__name__}"
        print(f"      API version probe failed ({last}); login stays on v{self.api_version}", file=sys.stderr)
        return None

    def _peer_major(self) -> int:
        """This Controller's peer version (core.utils.peer_major). A non-numeric value stays on the v24 login body."""
        return peer_major(self.api_version)

    def _identity_provider_names(self) -> list:
        """Provider display names are public. A mismatch is a 403, not a bad password.

        Kept per Controller for the session, like the peer version, so later
        menus do not ask again.
        """
        cached = _PROVIDERS_SEEN.get(self.agip.lower())
        if cached:
            return list(cached)
        try:
            response = _http().get(
                f"{self.base_url}/identity-providers/names",
                headers=self.headers,
                verify=self._verify(),
                timeout=API_TIMEOUT,
                allow_redirects=False,
            )
        except requests.exceptions.RequestException as exc:
            if DEBUG:
                print(f"      DEBUG providers: {exc}", file=sys.stderr)
            if _is_connect_failure(exc):
                # Nothing answered. When the version was learned earlier this
                # session (no probe ran), this is the first call to the address;
                # login reads this and moves on instead of waiting again.
                self._unreachable = exc
            return []
        if DEBUG:
            print(
                f"      DEBUG providers status={response.status_code}",
                file=sys.stderr,
            )
        # print(f"DEBUG providers: status={response.status_code}")
        if response.status_code != 200:
            return []
        try:
            payload = response.json()
        except ValueError:
            return []
        data = payload.get("data") if isinstance(payload, dict) else payload
        names = []
        if isinstance(data, list):
            for item in data:
                if isinstance(item, str) and item.strip():
                    names.append(item.strip())
                elif isinstance(item, dict):
                    name = str(item.get("name") or item.get("displayName") or "").strip()
                    if name:
                        names.append(name)
        if names:
            _PROVIDERS_SEEN[self.agip.lower()] = list(names)
        return names

    @staticmethod
    def _match_provider(wanted: str, names: list) -> str:
        """Use the Controller's spelling when it differs only by case."""
        if not names:
            return wanted
        for name in names:
            if name == wanted:
                return name
        for name in names:
            if name.lower() == (wanted or "").lower():
                return name
        return wanted

    def _login_payload(self, username: str, password: str, provider_name: str) -> Dict[str, str]:
        """6.7 accepts machineId. 7.0 (peer 25) requires deviceId. Same UUID either way."""
        field = "deviceId" if self._peer_major() >= 25 else "machineId"
        self._login_id_field = field
        # print(f"DEBUG login id field={field} peer={self.api_version}")
        return {
            field: self.machine_id,
            "providerName": provider_name,
            "username": username,
            "password": password,
        }

    def login(self, username: str, password: str, provider: Optional[str] = None) -> str:
        """Step 1: POST /admin/login. FQDN first; IP if connect/HTTP fails (not 401/403).

        One collective CA covers both names. If the FQDN file exists, the IP
        fallback reuses it instead of demanding a second .cer.
        """
        provider_name = provider or self.provider
        last_connect_error: Optional[Exception] = None
        # Why the FQDN failed, for the fallback line: "unreachable" was printed
        # even when the FQDN answered but its certificate did not name it.
        fqdn_failure = ""
        pinned = ""
        # Addresses skipped only because their CA file is missing. They are
        # reported once, as one E06 naming every file looked for: before, each
        # address printed its own E06 and the caller added "LOGIN FAILED: Could
        # not reach" (E02), although nothing was contacted.
        no_ca: List[str] = []
        # Plain "<address> (<reason>)" for each address that did not answer.
        failures: List[str] = []
        # The first certificate problem (CA mismatch, weak key), reported in
        # place of "Could not reach" when no address worked (ControllerTlsError).
        tls_problem: Optional[ControllerTlsError] = None
        for host in self.endpoints:
            self._set_endpoint(host)
            if not insecure_api_enabled():
                try:
                    self._ca_bundle = require_ca_file(host)
                    pinned = self._ca_bundle
                except CaPinError as exc:
                    if pinned and not exc.fatal:
                        self._ca_bundle = pinned
                    elif not exc.fatal and trust_system_store():
                        # No certs/ file for this address: the system store is used instead.
                        self._ca_bundle = ""
                    else:
                        last_connect_error = exc
                        if exc.fatal:
                            break
                        no_ca.append(host)
                        continue
            unreachable = self._use_controller_api_version()
            if unreachable is not None:
                last_connect_error = unreachable
                failures.append(f"{host} ({_network_reason(unreachable)})")
                self._say_unreachable(host, unreachable)
                continue
            self._unreachable = None
            names = self._identity_provider_names()
            if self._unreachable is not None:
                last_connect_error = self._unreachable
                failures.append(f"{host} ({_network_reason(self._unreachable)})")
                self._say_unreachable(host, self._unreachable)
                continue
            provider_name = self._match_provider(provider or self.provider, names)
            if DEBUG and names and provider_name not in names:
                print(
                    f"      DEBUG provider {provider_name!r} not in {names!r}",
                    file=sys.stderr,
                )
            tls_info = None
            if cnsa_strict():
                # Before the password goes out: a certificate key below CNSA 2.0
                # stops this Controller. A probe that cannot connect is left to
                # the login itself, which reports the real network error.
                try:
                    tls_info = self._peer_tls(host)
                    problem = self._cert_key_problem(tls_info)
                except Exception as exc:  # noqa: BLE001
                    problem = ""
                    # print(f"DEBUG tls {host}: certificate probe failed ({type(exc).__name__})")
                if problem:
                    print_error(
                        "E18",
                        f"{host}: {problem}. CNSA_STRICT is on, so no password was sent.",
                    )
                    last_connect_error = RuntimeError(f"{host}: {problem}")
                    continue
            payload = self._login_payload(username, password, provider_name)
            self._login_retried = False
            try:
                response = _http().post(
                    f"{self.base_url}/login",
                    headers=self.headers,
                    json=payload,
                    verify=self._verify(),
                    timeout=API_TIMEOUT,
                    allow_redirects=False,
                )
                if DEBUG:
                    print(
                        f"      DEBUG login POST accept={self.headers.get('Accept')!r} "
                        f"id_field={self._login_id_field} status={response.status_code}",
                        file=sys.stderr,
                    )
            except requests.exceptions.SSLError as exc:
                last_connect_error = exc
                if _cert_key_too_weak(exc):
                    # The certificate key itself is below the floor: a TLS
                    # setting, not a password or network problem.
                    tls_problem = tls_problem or self._weak_key_problem(host)
                    print(f"      {host}: {tls_problem.args[0]}", file=sys.stderr)
                elif _cnsa_tls_refused(exc):
                    print_error(
                        "E18",
                        f"{host} does not offer CNSA-grade TLS (TLS 1.2, ECDHE AES-256-GCM, P-384, "
                        "RSA keys of 3072 bits or more). CNSA_STRICT is on.",
                    )
                elif _cert_untrusted(exc):
                    # The chain the Controller sends does not lead to the CA file:
                    # name both, so a wrong file or a re-signing device is plain.
                    tls_problem = tls_problem or self._untrusted_problem(host)
                    print(f"      {host}: {tls_problem.args[0]}", file=sys.stderr)
                elif _cert_name_mismatch(exc):
                    print(f"      TLS: the certificate from {host} does not list that name; trying the next address.",
                          file=sys.stderr)
                    if host == self.fqdn:
                        fqdn_failure = "certificate does not list this name"
                else:
                    print(
                        f"      TLS verify failed for {host} (self-signed or untrusted CA).",
                        file=sys.stderr,
                    )
                continue
            except (requests.ConnectionError, requests.Timeout, OSError) as exc:
                last_connect_error = exc
                failures.append(f"{host} ({_network_reason(exc)})")
                self._say_unreachable(host, exc)
                continue
            named = self._version_in_text(response.text or "")
            if (
                response.status_code == 403
                and named
                and named != str(self.api_version)
            ):
                # Only retry when the Controller names the Accept it wants. A blind v25 retry still 403s.
                print(f"      Accept rejected; retrying peer {named}", file=sys.stderr)
                self._set_peer_version(named)
                payload = self._login_payload(username, password, provider_name)
                # Same handling as the first POST: a network error here tries the IP fallback, not a traceback.
                try:
                    response = _http().post(
                        f"{self.base_url}/login",
                        headers=self.headers,
                        json=payload,
                        verify=self._verify(),
                        timeout=API_TIMEOUT,
                        allow_redirects=False,
                    )
                except requests.exceptions.SSLError as exc:
                    last_connect_error = exc
                    print(f"      TLS verify failed for {host} on the retry.", file=sys.stderr)
                    continue
                except (requests.ConnectionError, requests.Timeout, OSError) as exc:
                    last_connect_error = exc
                    failures.append(f"{host} ({_network_reason(exc)}, on the retry)")
                    self._say_unreachable(host, exc)
                    continue
                if DEBUG:
                    # print(f"DEBUG login retry status={response.status_code}")
                    print(
                        f"      DEBUG login retry status={response.status_code} "
                        f"accept={self.headers.get('Accept')!r}",
                        file=sys.stderr,
                    )
            if response.status_code != 200:
                if response.status_code in API_AUTH_FAIL_CODES:
                    self._handle_login_error(response, username, provider_name)
                later = self.endpoints[self.endpoints.index(host) + 1:] if host in self.endpoints else []
                print(f"      {host} returned HTTP {response.status_code}" + (f"; trying {later[0]}" if later else ""),
                      file=sys.stderr)
                last_connect_error = RuntimeError(f"HTTP {response.status_code} from {host}")
                continue
            # print(f"DEBUG login: host={host!r} status={response.status_code}")
            try:
                data = response.json()
            except ValueError:
                raise RuntimeError(
                    f"Login returned non-JSON (HTTP {response.status_code}): "
                    f"{_strip_controls((response.text or '')[:LOGIN_BODY_PREVIEW])}"
                )
            if not isinstance(data, dict):
                raise RuntimeError("Login JSON was not an object")
            token = data.get("token")
            if not token:
                raise ValueError(
                    "Login response did not contain an API token. "
                    f"HTTP {response.status_code}."
                )
            self.headers["Authorization"] = f"Bearer {token}"
            # The admin's privileges, when the Controller lists them in the login
            # reply (user.privileges). Menu C reads Edit rights from here: Edit
            # cannot be probed without a real change. None when not listed.
            user_info = data.get("user")
            privs = user_info.get("privileges") if isinstance(user_info, dict) else None
            self.login_privileges = privs if isinstance(privs, list) else None
            # print(f"DEBUG login: privileges listed={self.login_privileges is not None} n={len(self.login_privileges or [])}")
            if not self._logout_registered:
                atexit.register(self.logout)
                self._logout_registered = True
            if host != self.fqdn and self.fqdn:
                why = fqdn_failure or "unreachable"
                print(f"      Using IP fallback {host} (FQDN {self.fqdn}: {why})", file=sys.stderr)
                if fqdn_failure:
                    print("      Hint: reissue the Controller certificate with this FQDN in its subject alternative "
                          "names, so login does not depend on the IP.", file=sys.stderr)
            if DEBUG:
                self._debug_tls(host, tls_info)
            return token
        if isinstance(last_connect_error, CaPinError):
            if last_connect_error.fatal or not no_ca:
                raise last_connect_error
            files = ", ".join(os.path.basename(ca_candidates(h)[0]) for h in no_ca)
            # print(f"DEBUG login: no CA file for {no_ca}")
            raise CaPinError(
                f"No CA file for {' or '.join(no_ca)}; nothing was contacted and no password was sent. "
                f"Put the root CA of the certificate the Controller presents on its admin port (the Appgate SDP CA with "
                f"AppGate's default admin certificate) into {os.path.dirname(ca_candidates(no_ca[0])[0])} as {files} "
                "(one is enough)"
            )
        if tls_problem is not None:
            # The Controller answered; its certificate was the problem. Nothing was sent.
            raise tls_problem
        if failures:
            # Each address once, with its reason; the FQDN was repeated before
            # ("Could not reach Controller X: X: name does not resolve").
            raise RuntimeError(f"Could not reach the Controller at any address: {', '.join(failures)}")
        raise RuntimeError(
            f"Could not reach Controller {self.fqdn or self.fallback_ip}: {last_connect_error}"
        )

    def _weak_key_problem(self, host: str) -> ControllerTlsError:
        """E18: the Controller certificate's key is below what this connection accepts; names the key when it can be read."""
        try:
            info = self._peer_tls_unverified(host)
            key = f"{info['kind']} {info['size']}".strip()
        except Exception:  # noqa: BLE001 - the reason is enough without the key name
            key = ""
        what = f"its certificate key ({key})" if key else "its certificate key"
        if cnsa_strict():
            return ControllerTlsError(
                f"{what} is below the CNSA minimum (RSA-3072 or P-384). No password was sent.", "E18",
                "Reissue the Controller's admin certificate with RSA-3072+ or P-384, or turn CNSA_STRICT off in menu S "
                "(relaxes TLS and SSH for every Controller and box).")
        return ControllerTlsError(
            f"{what} is below what this computer's TLS settings accept. No password was sent.", "E18",
            "Reissue the Controller's admin certificate with a larger key, or check this host's crypto policy "
            "(update-crypto-policies --show on RHEL).")

    def _untrusted_problem(self, host: str) -> ControllerTlsError:
        """E06: the presented chain does not lead to the CA file; names the certificate's issuer and the file's CA."""
        subject, issuer = _presented_certificate(host)
        ca_path = self._ca_bundle if isinstance(self._ca_bundle, str) else ""
        ca_name = _ca_file_subject(ca_path) if ca_path else ""
        file_part = (f"the CA file {os.path.basename(ca_path)} is {ca_name or 'another CA'}" if ca_path
                     else "the CA file does not match")
        if issuer:
            reason = (f"port {APPGATE_ADMIN_PORT} presents a certificate for {subject or '?'} issued by {issuer}; "
                      f"{file_part}, which did not sign it. No password was sent.")
        else:
            reason = (f"the certificate on port {APPGATE_ADMIN_PORT} is not signed by the CA file ({file_part}). "
                      "No password was sent.")
        return ControllerTlsError(
            reason, "E06",
            f"Put the root CA of the certificate port {APPGATE_ADMIN_PORT} presents in certs/ (menu C, Controller CA "
            f"file); check it with: openssl s_client -connect {host}:{APPGATE_ADMIN_PORT} -showcerts. If the "
            "Controller itself presents a certificate from your CA file's CA, a device on the network is re-signing "
            "HTTPS: ask for this host's traffic to the Controller to be exempted from TLS inspection.")

    def _peer_tls_unverified(self, host: str) -> Dict[str, Any]:
        """The presented certificate's key type and size, read with verification off (naming only, nothing sent)."""
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import ec, rsa

        with socket.create_connection((host, APPGATE_ADMIN_PORT), timeout=API_TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
        pub = x509.load_der_x509_certificate(der).public_key()
        if isinstance(pub, rsa.RSAPublicKey):
            return {"kind": "RSA", "size": pub.key_size}
        if isinstance(pub, ec.EllipticCurvePublicKey):
            return {"kind": "EC", "size": pub.curve.name}
        return {"kind": type(pub).__name__, "size": ""}

    def _say_unreachable(self, host: str, exc: BaseException) -> None:
        """One plain line per address that did not answer; "trying <next>" only when another address is left."""
        later = self.endpoints[self.endpoints.index(host) + 1:] if host in self.endpoints else []
        tail = f"; trying {later[0]}" if later else ""
        print(f"      {host}: {_network_reason(exc)}{tail}", file=sys.stderr)
        if DEBUG:
            print(f"      DEBUG {host}: {exc}", file=sys.stderr)

    def _peer_tls(self, host: str) -> Dict[str, Any]:
        """One extra TLS handshake to read what the Controller negotiates and its certificate key.

        requests hides its socket, so the strict check and the DEBUG line use
        this probe, with the same kind of context the session uses (CNSA when
        CNSA_STRICT is on). It sends no request, no password and no token; the
        certificate is public data. Raises on a connect or handshake error.
        """
        if cnsa_strict():
            ctx = _cnsa_context_for(self._verify())
        else:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, APPGATE_ADMIN_PORT), timeout=API_TIMEOUT) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                version, cipher = tls.version(), (tls.cipher() or ("?",))[0]
                der = tls.getpeercert(binary_form=True)
        info: Dict[str, Any] = {"version": version, "cipher": cipher, "kind": "?", "size": "", "sig": "?"}
        if der:
            from cryptography import x509
            from cryptography.hazmat.primitives.asymmetric import ec, rsa

            cert = x509.load_der_x509_certificate(der)
            pub = cert.public_key()
            if isinstance(pub, ec.EllipticCurvePublicKey):
                info.update(kind="EC", size=pub.curve.name)
            elif isinstance(pub, rsa.RSAPublicKey):
                info.update(kind="RSA", size=pub.key_size)
            else:
                info.update(kind=type(pub).__name__)
            info["sig"] = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "?"
        return info

    @staticmethod
    def _cert_key_problem(info: Dict[str, Any]) -> str:
        """Why a Controller certificate key is below CNSA 2.0 (P-384 / RSA-3072), or "".

        The strict TLS context already refuses an RSA key below 3072 bits
        (security level 3) and a P-256 key (no P-256 signature algorithm), at
        the handshake. This is a second check on the key itself, so a later
        change to the context cannot quietly accept a weak certificate. Level 4
        is not an option: it would also refuse RSA 4096.
        """
        kind, size = info.get("kind"), info.get("size")
        if kind == "EC":
            return "" if size in ("secp384r1", "secp521r1") else f"EC {size} certificate key (CNSA needs P-384 or P-521)"
        if kind == "RSA":
            return "" if isinstance(size, int) and size >= 3072 else f"RSA {size} certificate key (CNSA needs 3072 bits or more)"
        return f"{kind} certificate key (CNSA needs P-384, P-521 or RSA-3072+)"

    def _debug_tls(self, host: str, info: Optional[Dict[str, Any]] = None) -> None:
        """DEBUG: the TLS the Controller negotiates (version, cipher, certificate key), for strict-mode checks.

        info is the strict-mode certificate check's result when there was one,
        so no second handshake is made for this line.
        """
        try:
            if info is None:
                info = self._peer_tls(host)
            size = f" {info['size']}" if info.get("size") != "" else ""
            print(
                f"      DEBUG tls {host}: {info['version']} {info['cipher']}; "
                f"certificate key {info['kind']}{size}, signed {info['sig']}",
                file=sys.stderr,
            )
        except Exception as exc:  # noqa: BLE001 - a diagnostic must never fail the login
            print(f"      DEBUG tls {host}: probe failed ({type(exc).__name__})", file=sys.stderr)

    def logout(self) -> None:
        """Revoke the bearer token on the Controller. A logout failure must not turn a finished job into a failure.

        AppGate's API 24 and 25 specs document logout as POST
        /admin/authentication/logout (204: "The tokens are revoked
        immediately"). The old DELETE /admin/login is not in either spec and
        both Controllers answered 405, so tokens were never revoked.
        """
        token = self.headers.pop("Authorization", "")
        if not token:
            return
        try:
            response = _http().post(
                f"{self.base_url}/authentication/logout",
                headers={**self.headers, "Authorization": token},
                verify=self._verify(),
                timeout=API_TIMEOUT,
                allow_redirects=False,
            )
        except Exception as exc:  # noqa: BLE001 - logout is best effort
            if DEBUG:
                print(f"      DEBUG logout: {self.fqdn or self.agip} failed ({type(exc).__name__})", file=sys.stderr)
            return
        if DEBUG and response.status_code != 204:
            # Status only: the token is gone from this process either way.
            print(f"      DEBUG logout: {self.fqdn or self.agip} answered HTTP {response.status_code}, not 204",
                  file=sys.stderr)

    def _handle_login_error(self, response: requests.Response, _username: str, provider: str) -> None:
        """Raise one plain reason for a refused login (401/403); the caller prints it once as E02.

        It used to print its own "ERROR: ..." block plus three generic tips
        (two of them about providerName and the id field, which do not apply to
        a wrong password), and the caller then printed two more E02 blocks.
        The Controller's text is redacted and cleaned of control characters.
        """
        try:
            body = response.json()
            msg = _strip_controls(redact_preview(str(body.get("message", response.text)), LOGIN_BODY_PREVIEW))
            err_id = body.get("id", "")
            failure = body.get("failureType", "")
        except (ValueError, TypeError, AttributeError, requests.JSONDecodeError):
            msg = _strip_controls(redact_preview(response.text or f"HTTP {response.status_code}", LOGIN_BODY_PREVIEW))
            err_id = ""
            failure = ""
        code = response.status_code
        if DEBUG:
            # The id field and provider only matter for a few replies; shown for tracing, not as advice.
            print(f"      DEBUG login refused: HTTP {code} id={err_id!r} failure={failure!r} provider={provider!r} "
                  f"id_field={self._login_id_field}", file=sys.stderr)
        if code == 401:
            if "MFA" in msg or failure == "MfaRequired" or "twofactor" in msg.lower():
                reason = "Admin MFA is on for this API user; exempt it, or use a provider with token login"
            elif "unauthorized" in str(err_id) or "Invalid username or password" in msg:
                reason = f"the API user name or password is wrong (provider {provider})"
            else:
                reason = msg
            raise RuntimeError(f"API login refused (HTTP 401): {reason}")
        if code == 403:
            # The Controller's text usually ends in its own period; strip it so
            # the line does not read "rights.." once ours is added.
            raise RuntimeError(
                f"API login refused (HTTP 403) for {_username}: {msg.rstrip(' .')}. The account signed in but is "
                "denied admin access; check its Admin Role"
            )
        raise RuntimeError(f"Login failed (HTTP {code}): {msg}")

    # Rights the tools need (README "API Admin Role"): label, collection probed by a
    # one-item read-only GET. Edit Appliance has no safe probe; it is read from
    # the login reply instead.
    RIGHTS_VIEW_PROBES = (
        ("View Appliance", "/appliances"),
        ("View Site", "/sites"),
        ("View Client Profile", "/client-profiles"),
    )

    def check_rights(self) -> List[Dict[str, Any]]:
        """Which of the tools' required admin rights this login has. Read-only; changes nothing.

        Each entry: {"right", "ok" (True / False / None = could not tell), "note"}.
        Views are proven with a one-item GET (403 = missing). Edit Appliance is
        read from the privileges in the login reply (type Edit or All on target
        Appliance or All); a scope limited to tags or IDs is noted, because it
        may not cover every box. Client Profile View matters on portals only.
        """
        out: List[Dict[str, Any]] = []
        for label, path in self.RIGHTS_VIEW_PROBES:
            try:
                # Same request shape as _paged_get (vendor Accept, a 0-49 page): a
                # one-item "0-0" range was refused with HTTP 422 on a live Controller.
                response = _http().get(
                    f"{self.base_url}{path}",
                    headers=self.headers,
                    params={"range": f"0-{APPLIANCE_LIST_PAGE - 1}"},
                    verify=self._verify(),
                    timeout=API_TIMEOUT,
                    allow_redirects=False,
                )
                code = response.status_code
            except Exception as exc:  # noqa: BLE001 - one probe failing must not hide the others
                out.append({"right": label, "ok": None, "note": f"could not check: {type(exc).__name__}"})
                continue
            # print(f"DEBUG rights: GET {path} -> {code}")
            if code in (200, 206):
                out.append({"right": label, "ok": True, "note": ""})
            elif code == 403:
                out.append({"right": label, "ok": False, "note": "missing (HTTP 403)"})
            else:
                out.append({"right": label, "ok": None, "note": f"could not check (HTTP {code})"})
                if DEBUG:
                    # The Controller's reason (redacted, short) so a 4xx can be explained.
                    reason = _strip_controls(redact_preview(getattr(response, "text", "") or "", DEBUG_BODY_PREVIEW))
                    print(f"      DEBUG rights: GET {path} -> {code} {reason!r}", file=sys.stderr)
        self._client_profile_if_no_portal(out)
        privs = getattr(self, "login_privileges", None)
        needs_status = self._peer_major() >= STATUS_RIGHT_MIN_PEER
        if privs is None:
            out.append({"right": "Edit Appliance", "ok": None,
                        "note": "the Controller did not list privileges at login; check the Admin Role"})
            if needs_status:
                out.append({"right": "Check Status Appliance", "ok": None,
                            "note": "the Controller did not list privileges at login; check the Admin Role"})
            return out
        out.append(self._privilege_entry(privs, "Edit Appliance", ("edit",)))
        if needs_status:
            # 7.0 answers the status call with "n/a" for every box (no health,
            # no CPU) when this right is missing, instead of refusing it.
            entry = self._privilege_entry(privs, "Check Status Appliance", ("checkstatus",))
            if entry["ok"] is False:
                entry["note"] = "missing: appliance health reads n/a on 7.0 without it"
            out.append(entry)
        else:
            out.append({"right": "Check Status Appliance", "ok": True,
                        "note": f"not needed on this v{self.api_version} Controller"})
        return out

    def _client_profile_if_no_portal(self, rights: List[Dict[str, Any]]) -> None:
        """A missing View Client Profile is "not needed" when no appliance in this collective is a portal.

        The right is used only by a portal's PUT (portal.profiles[]). Before,
        the menu C test login failed the API on a collective with no portal,
        a false failure. If the appliance list cannot be read the right stays
        missing (fail closed: the operator checks the Admin Role).
        """
        entry = next((r for r in rights if r["right"] == "View Client Profile"), None)
        if entry is None or entry["ok"] is not False:
            return
        try:
            appliances = self._paged_get("/appliances")
        except Exception:  # noqa: BLE001 - keep the right as missing
            return
        from core.inventory import appliance_functions

        portals = [a for a in appliances if isinstance(a, dict) and "portal" in appliance_functions(a)]
        # print(f"DEBUG rights: client profile 403, portals={len(portals)} of {len(appliances)}")
        if not portals:
            entry["ok"] = True
            entry["note"] = "not needed (no portal in this collective)"
        else:
            entry["note"] = f"missing (HTTP 403); needed by {len(portals)} portal(s)"

    def extra_privileges(self) -> List[str]:
        """Change rights in the login reply that the tools never use, as "Type on Target" lines.

        Least privilege: a leaked API password should not open policy,
        entitlement or full-admin rights the toolkit does not need. View rights
        are read-only and not listed. Edit (and Check Status on 7.0) on
        Appliance are what the tools need; type All, target All, or any other
        change right is listed. Empty when the Controller did not list
        privileges at login (nothing to judge). Advisory only: nothing fails on it.
        """
        privs = getattr(self, "login_privileges", None)
        if not isinstance(privs, list):
            return []
        # Check Status on Appliance is a read of the box status; it is needed on
        # 7.0 and harmless on 6.7, so it is never listed as extra.
        needed = {("edit", "appliance"), ("checkstatus", "appliance")}
        out: List[str] = []
        for p in privs:
            if not isinstance(p, dict) or not str(p.get("type") or "").strip():
                # An entry with no type grants nothing nameable; "? on ?" was noise.
                continue
            kind, target = _privilege_name(p.get("type")), _privilege_name(p.get("target"))
            if kind == "view" or (kind, target) in needed:
                continue
            # Controller text goes to the console: cleaned like names and health elsewhere.
            line = f"{_strip_display(str(p.get('type')))} on {_strip_display(str(p.get('target') or '?'))}"
            if line not in out:
                out.append(line)
        # print(f"DEBUG rights: extra change rights n={len(out)}")
        return out

    @staticmethod
    def _privilege_entry(privs: List[Any], label: str, types: Tuple[str, ...]) -> Dict[str, Any]:
        """One rights-check line from the login privileges: `types` (or All) on target Appliance (or All).

        Type names are compared without spaces, underscores or case, so
        "Check Status", "CheckStatus" and "check_status" all match.
        """
        found = [
            p for p in privs
            if isinstance(p, dict)
            and _privilege_name(p.get("type")) in (*types, "all")
            and _privilege_name(p.get("target")) in ("appliance", "all")
        ]
        if not found:
            return {"right": label, "ok": False, "note": "missing from the Admin Role"}
        scoped = all(not (isinstance(p.get("scope"), dict) and p["scope"].get("all")) for p in found)
        return {"right": label, "ok": True,
                "note": "scope limited to tags or IDs; make sure it covers every box" if scoped else ""}

    def _paged_get(
        self, path: str, start: int = 0, seed: Optional[list] = None, ranged: bool = True
    ) -> list:
        """GET a 6.7 collection. range is a query param; total is in JSON 'range' (0-49/123).

        Always the vendor Accept header: the spec allows no other on collections.
        ranged=False sends one GET with no range parameter (the spec default is all
        objects) and returns that one reply; used for the status retry.
        """
        # seed/start continue from a page the caller already has, so it is not fetched twice.
        items: list = list(seed or [])
        page = APPLIANCE_LIST_PAGE
        while True:
            end = start + page - 1
            response = _http().get(
                f"{self.base_url}{path}",
                headers=self.headers,
                params={"range": f"{start}-{end}"} if ranged else None,
                verify=self._verify(),
                timeout=API_TIMEOUT,
                allow_redirects=False,
            )
            if response.status_code not in (200, 206):
                response.raise_for_status()
            try:
                payload = response.json()
            except ValueError as exc:
                raise RuntimeError(f"GET {path} returned non-JSON") from exc
            body_range = ""
            if isinstance(payload, list):
                chunk = payload
            elif isinstance(payload, dict):
                chunk = payload.get("data")
                body_range = str(payload.get("range") or "")
            else:
                chunk = None
            if not isinstance(chunk, list):
                # A reply with no list in it is not "no appliances": reading it
                # as empty made a broken Controller reply look like an empty
                # collective, so nothing was selected and nothing was said.
                # print(f"DEBUG paged_get: {path} unexpected {type(payload).__name__}")
                raise RuntimeError(
                    f"GET {path} returned an unexpected reply (a JSON {type(payload).__name__} "
                    "with no list of items); check the Controller version and the API user's View rights"
                )
            # print(f"DEBUG paged_get: path={path} start={start} n={len(chunk)}")
            if not chunk:
                break
            if not ranged:
                return (items + chunk)[:APPLIANCE_LIST_MAX]
            if items and chunk and items[0] == chunk[0]:
                break
            items.extend(chunk)
            if len(items) >= APPLIANCE_LIST_MAX:
                return items[:APPLIANCE_LIST_MAX]
            total = _range_total(body_range)
            if total is not None:
                if len(items) >= total:
                    break
                start = len(items)
                continue
            if len(chunk) < page:
                break
            start += len(chunk)
            if start > APPLIANCE_LIST_MAX:
                break
        return items

    def _get_appliance(self, appliance_id: Optional[str] = None, *, fresh: bool = False) -> Dict[str, Any]:
        """GET one appliance and remember its ETag or version. The later PUT sends it as If-Match so a parallel edit is not overwritten.

        The reply of this run's own PUT to the same appliance, if it is younger
        than APPLIANCE_PUT_REUSE_SEC, is used once instead of a new GET (the PUT
        reply is the full updated appliance). fresh=True always GETs: a rollback
        must start from what the Controller holds now.
        """
        aid = appliance_id
        if not aid:
            raise RuntimeError("Appliance ID is not set.")
        cached = None if fresh else (self._take_put_reply(str(aid)) or self._take_get_reply(str(aid)))
        if cached is not None:
            payload, token = cached
            self._appliance_match[str(aid)] = token
            # print(f"DEBUG appliance {aid}: reusing the PUT reply instead of a GET")
            if DEBUG:
                print(f"      DEBUG api GET /admin/appliances/{aid} skipped (reused a recent PUT or GET reply)", file=sys.stderr)
            return payload
        response = _http().get(
            f"{self.base_url}/appliances/{aid}",
            headers=self.headers,
            verify=self._verify(),
            timeout=API_TIMEOUT,
            allow_redirects=False,
        )
        response.raise_for_status()
        payload = response.json()
        if not isinstance(payload, dict):
            raise RuntimeError(f"GET appliance {aid} returned non-object JSON")
        self._remember_match(aid, response, payload)
        _log_unknown_appliance_keys(payload, f"GET /appliances/{aid}")
        self._keep_get_reply(str(aid), payload)
        return payload

    def _keep_get_reply(self, aid: str, payload: Dict[str, Any]) -> None:
        """Keep this GET for the next _get_appliance of the same box (APPLIANCE_GET_REUSE_SEC; off at 0).

        The preview GETs every box, then the live step GETs it again only to
        get the same document. Reuse is once, only with a version token (the
        PUT's If-Match then still names what the preview saw, so the Controller
        can refuse a stale write), and any PUT drops it (_put_appliance_body).
        """
        if APPLIANCE_GET_REUSE_SEC <= 0:
            return
        token = self._appliance_match.get(aid, "")
        if not token:
            return
        if not hasattr(self, "_get_replies"):
            self._get_replies = {}
        self._get_replies[aid] = (time.monotonic(), copy.deepcopy(payload), token)

    def _take_get_reply(self, aid: str):
        """(appliance, If-Match token) from a recent GET of this appliance, used once; or None."""
        entry = (getattr(self, "_get_replies", None) or {}).pop(aid, None)
        if not entry or APPLIANCE_GET_REUSE_SEC <= 0:
            return None
        saved_at, payload, token = entry
        if time.monotonic() - saved_at > APPLIANCE_GET_REUSE_SEC:
            return None
        # print(f"DEBUG appliance {aid}: reusing the earlier GET")
        return copy.deepcopy(payload), token

    def _take_put_reply(self, aid: str):
        """(appliance, If-Match token) from a recent PUT reply of this appliance, used once; or None."""
        replies = getattr(self, "_put_replies", None) or {}
        entry = replies.pop(aid, None)
        if not entry or APPLIANCE_PUT_REUSE_SEC <= 0:
            return None
        saved_at, payload, token = entry
        if time.monotonic() - saved_at > APPLIANCE_PUT_REUSE_SEC:
            return None
        return copy.deepcopy(payload), token

    def _keep_put_reply(self, aid: str, response: requests.Response) -> None:
        """Keep a successful PUT reply for the next step, only when it is this appliance with a version.

        Without an id match or a version/ETag the reply cannot stand in for a
        GET (the next PUT would have no If-Match), so a GET happens as before.
        """
        if not hasattr(self, "_put_replies"):
            self._put_replies = {}
        self._put_replies.pop(aid, None)
        if APPLIANCE_PUT_REUSE_SEC <= 0:
            return
        try:
            payload = response.json()
        except ValueError:
            return
        if not isinstance(payload, dict) or str(payload.get("id") or "") != aid:
            return
        token = (response.headers.get("ETag") or "").strip()
        if not token:
            for key in ("version", "updated"):
                val = payload.get(key)
                if val not in (None, ""):
                    token = str(val)
                    break
        if token:
            self._put_replies[aid] = (time.monotonic(), payload, token)

    def note_rollback(self, aid: str, original: Dict[str, Any], allowed: tuple, what: str) -> None:
        """Keep the pre-PUT document in memory. The on-disk snapshot is redacted and cannot be PUT back."""
        self._rollback[str(aid)] = (copy.deepcopy(original), tuple(allowed), what)

    def restore_noted(self, aid: str) -> None:
        """PUT the saved slice onto a fresh GET so If-Match is current."""
        saved = self._rollback.get(str(aid))
        if not saved:
            raise AppliancePutError(f"No pre-PUT copy for {aid}")
        original, allowed, what = saved
        fresh = self._get_appliance(aid, fresh=True)
        body_src = copy.deepcopy(fresh)
        for path in allowed:
            _copy_saved_path(original, body_src, path)
        body = self._sanitize_appliance_for_put(body_src)
        self._assert_put_safe(fresh, body, allowed=allowed, what=what)
        self._put_appliance_body(body, what=what)

    def _remember_match(self, aid: str, response: requests.Response, payload: Dict[str, Any]) -> None:
        """A later PUT must send the GET version. Without it a parallel edit is overwritten."""
        token = (response.headers.get("ETag") or "").strip()
        if not token:
            for key in ("version", "updated"):
                val = payload.get(key)
                if val not in (None, ""):
                    token = str(val)
                    break
        self._appliance_match[str(aid)] = token

    @staticmethod
    def _sanitize_appliance_for_put(appliance: Dict[str, Any]) -> Dict[str, Any]:
        """GET often expands site to an object; PUT wants the site UUID. Never drop site."""
        body = dict(appliance)
        site = body.get("site")
        if isinstance(site, dict):
            site_id = site.get("id") or site.get("siteId")
            if not site_id:
                raise RuntimeError(
                    "Appliance site object has no id; refusing PUT that would drop site"
                )
            body["site"] = str(site_id)
        return body

    def _assert_put_safe(
        self,
        original: Dict[str, Any],
        body: Dict[str, Any],
        *,
        allowed: tuple,
        what: str,
    ) -> None:
        """Refuse PUT if anything outside *allowed* (plus site UUID reshape) changed."""
        diffs = _changed_paths(original, body)
        unexpected = []
        for item in diffs:
            path = item.lstrip("+-")
            if path == "site" and _site_uuid_reshape(original.get("site"), body.get("site")):
                continue
            if item == "+snmpServer":
                extra = set((body.get("snmpServer") or {})) - {"enabled", "snmpd.conf"}
                if extra:
                    unexpected.append(f"+snmpServer extra={sorted(extra)}")
                continue
            if _path_allowed(item, allowed):
                continue
            unexpected.append(item)
        if not unexpected:
            return
        # print(f"DEBUG put-safe: what={what!r} unexpected={unexpected!r}")
        if DEBUG:
            print(f"      DEBUG {what} PUT original:", file=sys.stderr)
            print(json.dumps(_redact_appliance_for_debug(original), indent=2, default=str), file=sys.stderr)
            print(f"      DEBUG {what} PUT body:", file=sys.stderr)
            print(json.dumps(_redact_appliance_for_debug(body), indent=2, default=str), file=sys.stderr)
        raise AppliancePutError(
            f"Refusing {what} PUT; unexpected field changes {unexpected}. "
            "Set DEBUG=True to dump GET/PUT bodies."
        )

    def _put_appliance_body(self, body: Dict[str, Any], *, what: str) -> None:
        """PUT the whole appliance with If-Match. No version token means no PUT. Error bodies are redacted, and common HTTP codes get a hint the operator can act on."""
        aid = body.get("id")
        if not aid:
            raise AppliancePutError(f"Refusing {what} PUT; appliance id missing")
        # A GET kept for reuse no longer matches the box once a PUT is sent.
        (getattr(self, "_get_replies", None) or {}).pop(str(aid), None)
        token = self._appliance_match.get(str(aid), "")
        if not token:
            raise AppliancePutError(
                f"Refusing {what} PUT; appliance GET did not include a version or ETag"
            )
        headers = dict(self.headers)
        headers["If-Match"] = token if token.startswith('"') or token.startswith("W/") else f'"{token}"'
        url = f"{self.base_url}/appliances/{aid}"
        put_response = _http().put(
            url,
            headers=headers,
            json=body,
            verify=self._verify(),
            timeout=API_TIMEOUT,
            allow_redirects=False,
        )
        if put_response.status_code == 200:
            self._keep_put_reply(str(aid), put_response)
        else:
            # A refused PUT may mean the copy is stale: the next step GETs again.
            getattr(self, "_put_replies", {}).pop(str(aid), None)
        if DEBUG and put_response.status_code == 200:
            # One line per successful appliance PUT, so v24 and v25 Controllers can be compared.
            match_kind = "ETag" if token.startswith(('"', "W/")) else "version"
            print(
                f"      DEBUG PUT ok peer v{self.api_version} {what} appliance={aid} If-Match={match_kind}",
                file=sys.stderr,
            )
        if put_response.status_code != 200:
            if DEBUG:
                print(f"      DEBUG {what} PUT HTTP {put_response.status_code}", file=sys.stderr)
                print(json.dumps(_redact_appliance_for_debug(body), indent=2, default=str), file=sys.stderr)
                # A 4xx body can echo the PUT document, so the same redaction as the normal error line applies.
                print(
                    _strip_controls(redact_preview(put_response.text or "", API_ERROR_BODY_PREVIEW)),
                    file=sys.stderr,
                )
            body_preview = _strip_controls(redact_preview(put_response.text or "", API_ERROR_BODY_PREVIEW))
            hint = ""
            text_l = (put_response.text or "").lower()
            if put_response.status_code in (409, 412):
                hint = " Hint: the appliance changed after the GET. Run the tool again."
            elif put_response.status_code == 422 and "portal.profiles" in text_l:
                hint = (
                    " Hint: Admin Role needs View on Client Profile "
                    "(portal.profiles[] are client profile names)."
                )
            elif put_response.status_code == 422 and "site" in text_l:
                hint = (
                    " Hint: this API user can View the appliance but may lack "
                    "Appliance Edit and/or Site access. In Admin UI check "
                    "Admin Role → Appliances (Edit) and Sites for this box."
                )
            elif put_response.status_code in (401, 403):
                hint = (
                    " Hint: check Admin Role privileges (Appliance View + Edit, "
                    "Site View, Client Profile View on portals) "
                    "for this Controller login."
                )
            raise AppliancePutError(
                f"Failed to update {what} (HTTP {put_response.status_code}): "
                f"{body_preview}{hint}"
            )

