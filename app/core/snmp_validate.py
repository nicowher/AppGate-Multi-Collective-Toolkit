"""Step 8 / SNMP-Walk: prove the new USM user works (at the user's level: authPriv unless a lab user says auth or noauth).

Lives in ``core/``. Called from ``tools/snmp_credentials.py`` (step 8) and
``tools/snmp_walk.py`` (menu 2).

Why walk at all: pin/push can succeed while snmpd still has stale usmUser
keys; a walk with the *passphrases* is the real acceptance test.

Menu 1 step 8 walks the address SSH found this session only. Menu 2 (no SSH)
uses that address too when an earlier menu found one; otherwise it tries the
same list SSH would (admin hostname, admin IP, then the other NIC IPs).
Attempts per address are tunable (WALK_IP_ATTEMPTS / WALK_FQDN_ATTEMPTS).
Install/prompt must stay on the main thread — workers cannot call input().

Backends: Net-SNMP snmpwalk (passphrases in a 0600 snmp.conf, not argv) or pysnmp.
SnmpSoft is detected and then skipped because it only accepts passwords on argv.
"""
import asyncio
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, List, Optional, Sequence, Tuple, Union

from core.utils import clean_for_terminal, lookup_addresses, print_error, prompt_yes
from core.checks import is_ip
from core.vendor import install_from_vendor
from config import (
    DEBUG,
    DEFAULT_SNMP_PORT,
    PKG_INSTALL_TIMEOUT,
    SNMP_AUTH_PROTOCOL,
    SNMP_PRIV_PROTOCOL,
    SNMPWALK_DETECT_TIMEOUT,
    SNMPWALK_HELP_TIMEOUT,
    SNMPWALK_TIMEOUT,
    SNMPWALK_PROBE_TIMEOUT,
    SNMPWALK_RETRIES,
    SNMP_WALK_OID,
    VALIDATION_RETRY_DELAY,
    WALK_ERROR_PREVIEW,
    WALK_FQDN_ATTEMPTS,
    WALK_IP_ATTEMPTS,
)
from core.snmp_model import AUTH_PROTOCOLS, PRIV_PROTOCOLS, canonical_auth, canonical_priv, oid_covers


# The tool's level names (rouser ... priv|auth|noauth) as Net-SNMP spells them.
_NETSNMP_LEVEL = {"priv": "authPriv", "auth": "authNoPriv", "noauth": "noAuthNoPriv"}
# pysnmp's "no auth" / "no priv" protocol OIDs, used if the named object is missing.
_NO_AUTH_OID = (1, 3, 6, 1, 6, 3, 10, 1, 1, 1)
_NO_PRIV_OID = (1, 3, 6, 1, 6, 3, 10, 1, 2, 1)


# None until pysnmp_crypto_problem first runs; then "" (loads) or the reason it does not.
_CRYPTO_PROBLEM: Optional[str] = None
_CRYPTO_LOCK = threading.Lock()


def pysnmp_crypto_problem() -> str:
    """Why pysnmp cannot encrypt (its cryptography library does not load), or "" when it can. Checked once per session.

    pysnmp itself only reports "Ciphering services not available" for every
    priv user and address, which reads like a wrong SNMP user or box. The usual
    cause is a compiled part built for another Python (cffi's
    _cffi_backend), so the first failure prints E15 naming it, once; the
    callers then fail each walk at once instead of retrying.
    """
    global _CRYPTO_PROBLEM
    with _CRYPTO_LOCK:
        if _CRYPTO_PROBLEM is not None:
            return _CRYPTO_PROBLEM
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # noqa: F401
            _CRYPTO_PROBLEM = ""
        except ImportError as exc:
            _CRYPTO_PROBLEM = str(exc) or type(exc).__name__
            # print(f"DEBUG walk: cryptography failed to load: {exc!r}")
            print_error(
                "E15",
                f"The SNMP walk cannot encrypt on Python {sys.version_info[0]}.{sys.version_info[1]}: "
                f"cryptography does not load ({_CRYPTO_PROBLEM})",
                "vendor/site must match this OS and Python. Use a supported Python, or run menu D on this machine.",
            )
        return _CRYPTO_PROBLEM


def _pysnmp_object(name: str, fallback: tuple):
    """The pysnmp protocol object by name (pysnmp 7 or older layout), or its OID tuple when pysnmp lacks it."""
    for mod in ("pysnmp.hlapi.v3arch.asyncio", "pysnmp.hlapi"):
        try:
            module = __import__(mod, fromlist=[name])
        except ImportError:
            continue
        obj = getattr(module, name, None)
        if obj is not None:
            return obj
    return fallback


# Answers that mean "nothing readable here" (outside the user's view, or not on this box).
_EMPTY_ANSWERS = ("no such object", "no such instance", "no more variables")


# Walk backends already named in DEBUG output this session, so the line prints once.
_BACKENDS_ANNOUNCED: set = set()

# SNMPv3 answers that settle the walk for a user: the box answered, so the
# same passphrases on another try or another address of the same box give the
# same result. Each maps to a plain hint for the operator. The texts are
# pysnmp's error indications and Net-SNMP's snmpwalk messages, lower case.
# "not in time window" is left out on purpose: it clears on the next try.
USM_ERROR_HINTS = (
    ("unknown usm user", "this user is not set up on the box"),
    ("unknown user name", "this user is not set up on the box"),
    ("wrong snmp pdu digest", "the user exists, but its auth passphrase or auth algorithm differs on the box"),
    ("authentication failure", "the user exists, but its auth passphrase or auth algorithm differs on the box"),
    ("authenticator mismatched", "the user exists, but its auth passphrase or auth algorithm differs on the box"),
    ("ciphering services not available or ciphertext is broken",
     "the auth matched, but the priv passphrase or priv algorithm differs on the box"),
    ("decryption error", "the auth matched, but the priv passphrase or priv algorithm differs on the box"),
    ("unsupported snmp security level", "the box has this user at a different security level"),
    ("unsupported security level", "the box has this user at a different security level"),
)


def walk_hint(error: str) -> str:
    """The plain hint for a walk error, or "" when the error is not a known SNMPv3 answer."""
    text = (error or "").lower()
    for needle, hint in USM_ERROR_HINTS:
        if needle in text:
            return hint
    return ""


def describe_walk_error(error: str) -> str:
    """One short reason for a FAILED line or a report: the backend's message without its prefix, plus the hint."""
    # The backend's text goes to the console and reports: no control or escape characters.
    text = clean_for_terminal(error or "").strip()
    for prefix in ("SNMP walk (pysnmp): ", "SNMP walk (pysnmp) "):
        if text.startswith(prefix):
            text = text[len(prefix):]
    hint = walk_hint(text)
    return f"{text} ({hint})" if hint else text


class SNMPValidator:
    """Walk one host list in the order given (Target.walk_endpoints) until one endpoint succeeds."""

    def __init__(self) -> None:
        """The walk tool is detected once per validator and the last error is kept for the caller's message."""
        self._tool: Optional[Tuple[Optional[str], Optional[str]]] = None
        self._last_walk_error = ""
        # Set per call by validate_snmp_walk: stop on a definite SNMPv3 answer.
        self._stop_on_usm = True
        # Set per call by validate_snmp_walk (one validator per walk; workers do not share one).
        self._auth = canonical_auth(SNMP_AUTH_PROTOCOL)
        self._priv = canonical_priv(SNMP_PRIV_PROTOCOL)
        self._oid = SNMP_WALK_OID.lstrip(".")
        self._level = "priv"

    @property
    def last_error(self) -> str:
        """Why the last walk failed, as one line for the operator (reason and hint); "" after a success."""
        return describe_walk_error(self._last_walk_error)

    def _usm_answered(self) -> bool:
        """True when the last error is a definite SNMPv3 answer and this walk stops on one (see USM_ERROR_HINTS)."""
        return self._stop_on_usm and bool(walk_hint(self._last_walk_error))

    def _set_walk_error(self, message: str) -> None:
        """Remember why the last address failed. DEBUG also prints it as it happens."""
        self._last_walk_error = message
        if DEBUG:
            print(f"      {message}", file=sys.stderr)

    def validate_snmp_walk(
        self,
        host: Union[str, Sequence[str]],
        user: str,
        auth: str,
        priv: str,
        engine_id: Optional[str] = None,
        label: str = "",
        auth_protocol: str = "",
        priv_protocol: str = "",
        oid: str = "",
        stop_on_usm: bool = True,
        level: str = "priv",
    ) -> bool:
        """Walk each address in order with the passphrases, and stop at the first success. A list means fallbacks; the order comes from Target.walk_endpoints.

        Per-address progress prints only with DEBUG: the caller prints the one
        result line for the box. On failure, last_error says why (the box's
        SNMPv3 answer with a plain hint, a timeout, or no answer).

        stop_on_usm: a definite SNMPv3 answer (unknown user, wrong digest)
        ends the walk for this user at once: no retry, no other address of the
        same box. Menu 1's walk right after a push passes False, because the
        Controller may still be reloading snmpd and the answer can change.

        auth_protocol / priv_protocol: the user's algorithms (empty: config.py's).
        oid: the subtree to read (empty: SNMP_WALK_OID). Success means an answer
        inside that subtree: with a view, an OID outside it answers with the
        next readable OID or "No Such Object", which used to count as success.
        level: the user's security level (priv, auth, noauth). A lab user with
        rouser ... auth has no priv key on the box, so an authPriv walk of it
        always failed; the walk now asks for the level the user was made with.
        """
        self._auth = canonical_auth(auth_protocol) or canonical_auth(SNMP_AUTH_PROTOCOL)
        self._priv = canonical_priv(priv_protocol) or canonical_priv(SNMP_PRIV_PROTOCOL)
        self._oid = (oid or SNMP_WALK_OID).lstrip(".")
        self._level = level if level in _NETSNMP_LEVEL else "priv"
        hosts: List[str] = [host] if isinstance(host, str) else [h for h in host if h]
        if not hosts:
            return False
        # print(f"DEBUG walk: hosts={hosts!r} engine={engine_id!r} user={user!r}")
        if DEBUG:
            print(f"      DEBUG walk: hosts={hosts} engine_set={bool(engine_id)}", file=sys.stderr)
        self._last_walk_error = ""
        self._stop_on_usm = stop_on_usm
        tag = label or "walk"
        failed: List[str] = []
        total = len(hosts)
        for i, addr in enumerate(hosts, 1):
            target = self._walk_target(addr)
            if not self._addr_is_ip(target) and lookup_addresses(target, SNMPWALK_PROBE_TIMEOUT) is None:
                # A name that does not resolve was walked like a timeout: retried,
                # with pysnmp's raw "getaddrinfo failed" text, once per user. It is
                # final for this address; the shared lookup cache means the next
                # user of this box does not ask DNS again.
                self._last_walk_error = f"{target} does not resolve"
                if DEBUG:
                    # Per-address progress is DEBUG only; the box's result line carries the reason.
                    more = "; trying the next address" if i < total else ""
                    print(f"      {tag}: {target} does not resolve{more}", file=sys.stderr, flush=True)
                failed.append(str(i))
                continue
            attempts = WALK_IP_ATTEMPTS if self._addr_is_ip(target) else WALK_FQDN_ATTEMPTS
            # Per-address progress only with DEBUG: the caller prints one result line per box.
            if DEBUG:
                print(f"      {tag} {i}/{total} {target}...", file=sys.stderr, flush=True)
            if self._validate_snmp_walk_one(target, user, auth, priv, engine_id, attempts):
                if DEBUG:
                    print(f"      {tag} {i} ok", file=sys.stderr, flush=True)
                return True
            failed.append(str(i))
            if self._usm_answered():
                # The box answered for this user; its other addresses reach the same snmpd.
                if DEBUG:
                    print(f"      {tag}: SNMPv3 answer is final; other addresses skipped", file=sys.stderr)
                break
        self._last_walk_error = self._last_walk_error or f"no answer on address {', '.join(failed)}"
        if DEBUG:
            print(f"      {tag} failed {' '.join(failed)}", file=sys.stderr, flush=True)
        return False

    @staticmethod
    def _walk_target(value: str) -> str:
        """Strip IPv6 brackets so pysnmp/Net-SNMP get a bare address."""
        text = (value or "").strip()
        if text.startswith("[") and text.endswith("]"):
            return text[1:-1]
        return text

    @staticmethod
    def _addr_is_ip(value: str) -> bool:
        """Attempt counts differ for names and IPs (WALK_FQDN_ATTEMPTS, WALK_IP_ATTEMPTS). Same test as core.checks.is_ip."""
        return is_ip(value)

    def _validate_snmp_walk_one(
        self,
        ip: str,
        user: str,
        auth: str,
        priv: str,
        engine_id: Optional[str] = None,
        max_attempts: int = WALK_FQDN_ATTEMPTS,
    ) -> bool:
        """One address with retries. If no walk tool is found it offers to install one, then uses Net-SNMP or pysnmp."""
        # Pick a walk backend. If none is installed, offer native Net-SNMP
        # (Linux/macOS) or fall back to pip/vendor pysnmp (Windows too).
        tool_type, executable = self._cached_detect()
        if tool_type is None:
            print("      SNMP walk tool not found. Installing...", file=sys.stderr)
            if not self._install_snmpwalk():
                # print(f"DEBUG walk: E16 no tool thread={threading.current_thread().name!r}")
                print_error(
                    "E16",
                    "No snmpwalk/pysnmp available",
                    "Install Net-SNMP or run: pip install pysnmp (menu D on air-gap).",
                )
                return False
            self._tool = None
            tool_type, executable = self._cached_detect()
            if tool_type is None:
                print("      Auto-install finished but no walk tool is available.", file=sys.stderr)
                return False
            print("      SNMP walk tool installed.", file=sys.stderr)

        if tool_type == "pysnmp" and self._level == "priv":
            problem = pysnmp_crypto_problem()
            if problem:
                # No retry: a library that cannot load fails the same way every
                # time, and the box is not at fault.
                self._set_walk_error(f"pysnmp cannot load its encryption library: {problem}")
                return False

        # cz-configd / snmpd may still be reloading; retry a few times.
        for attempt in range(1, max_attempts + 1):
            if attempt > 1 and self._usm_answered():
                # A definite SNMPv3 answer (unknown user, wrong digest): another try gives the same.
                break
            if attempt > 1:
                if DEBUG:
                    print(
                        f"      Retrying SNMP walk (attempt {attempt}/{max_attempts})...",
                        file=sys.stderr,
                    )
                time.sleep(VALIDATION_RETRY_DELAY)

            try:
                # print(f"DEBUG step8: backend={tool_type} target={ip} engine={engine_id}")
                if tool_type == "pysnmp":
                    if DEBUG and "pysnmp" not in _BACKENDS_ANNOUNCED:
                        # Once per session: it printed on every try, address and user.
                        _BACKENDS_ANNOUNCED.add("pysnmp")
                        print("      Using pysnmp for SNMP walk validation...", file=sys.stderr)
                    if self._validate_snmp_walk_pysnmp(ip, user, auth, priv, engine_id):
                        return True
                    continue

                # Passphrases go in a 0600 snmp.conf, never on argv.
                result = self._snmpwalk_with_conf(
                    executable, ip, user, auth, priv, engine_id
                )
                if result.returncode == 0 and self._answered_in_subtree(result.stdout):
                    return True
                if result.returncode == 0:
                    self._set_walk_error(f"SNMP walk got no answer under .{self._oid} (outside the user's view, or not on this box)")
                    continue
                self._set_walk_error(
                    f"SNMP walk failed (rc={result.returncode}): "
                    f"{result.stderr.strip()[:WALK_ERROR_PREVIEW] or result.stdout.strip()[:WALK_ERROR_PREVIEW]}"
                )
                if DEBUG:
                    print(
                        f"      cmd: {executable} -v3 -u {user} -l {_NETSNMP_LEVEL[self._level]} "
                        f"-a {self._auth} -x {self._priv} {ip} .{self._oid} "
                        "(passphrases in 0600 snmp.conf)",
                        file=sys.stderr,
                    )
            except subprocess.TimeoutExpired:
                self._set_walk_error(f"SNMP walk timed out after {SNMPWALK_TIMEOUT}s")

        if DEBUG:
            # Fewer tries than max_attempts when a definite SNMPv3 answer ended the loop early.
            print(f"      SNMP walk validation failed (up to {max_attempts} attempts)", file=sys.stderr)
        return False

    def _snmpwalk_with_conf(
        self, executable: str, ip: str, user: str, auth: str, priv: str, engine_id: str = ""
    ):
        """Run snmpwalk with passphrases in a 0600 conf file, not on argv.

        createUser uses SHA512; snmp.conf wants SHA-512 (the model's "conf" spelling).
        """
        auth_type = AUTH_PROTOCOLS[self._auth]["conf"]
        level = _NETSNMP_LEVEL[self._level]
        conf = f"defVersion 3\ndefSecurityName {user}\ndefSecurityLevel {level}\n"
        # Only the keys the level uses: an unused passphrase is not written to disk.
        if self._level != "noauth":
            conf += f"defAuthType {auth_type}\ndefAuthPassphrase {auth}\n"
        if self._level == "priv":
            conf += f"defPrivType {PRIV_PROTOCOLS[self._priv]['conf']}\ndefPrivPassphrase {priv}\n"
        tmp = tempfile.mkdtemp(prefix="mct-snmp-")
        path = os.path.join(tmp, "snmp.conf")
        fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
        try:
            os.write(fd, conf.encode("utf-8"))
        finally:
            os.close(fd)
        env = os.environ.copy()
        env["SNMPCONFPATH"] = tmp
        try:
            # -On: numeric OIDs, so the answer can be checked against the walked subtree.
            cmd = [executable, "-v3", "-l", level, "-On"]
            if engine_id:
                hex_id = engine_id[2:] if engine_id.lower().startswith("0x") else engine_id
                cmd.extend(["-e", f"0x{hex_id}"])
            cmd.extend([ip, f".{self._oid}"])
            return subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=SNMPWALK_TIMEOUT,
                env=env,
            )
        finally:
            try:
                os.remove(path)
                os.rmdir(tmp)
            except OSError:
                pass

    def _answered_in_subtree(self, stdout: str) -> bool:
        """snmpwalk -On output holds at least one real value inside the walked subtree."""
        for line in (stdout or "").splitlines():
            name, _sep, value = line.partition("=")
            oid = name.strip().lstrip(".")
            if oid and oid_covers(self._oid, oid) and not any(w in value.lower() for w in _EMPTY_ANSWERS):
                return True
        return False

    def _varbind_in_subtree(self, var_binds) -> bool:
        """pysnmp: the first answer is inside the walked subtree and is a value, not noSuchObject / endOfMibView."""
        for name, value in var_binds or ():
            oid = str(name).lstrip(".")
            kind = type(value).__name__.lower()
            if oid_covers(self._oid, oid) and not any(k in kind for k in ("nosuch", "endofmib")):
                return True
        return False

    def _cached_detect(self) -> Tuple[Optional[str], Optional[str]]:
        """Tool detection runs subprocesses, so it is done once per validator."""
        if self._tool is None:
            self._tool = self._detect_snmpwalk()
        return self._tool

    def _detect_snmpwalk(self) -> Tuple[Optional[str], Optional[str]]:
        """Return (backend, executable). backend is netsnmp, pysnmp, or None.

        SnmpSoft's snmpwalk is never used: it only takes passphrases on the
        command line, where other local users can read them. It is still probed
        for, because its --help would otherwise pass the Net-SNMP check below.
        Before, detection returned it and the walk then fell back to pysnmp
        without saying why; now it is skipped here and the operator is told once.
        """
        candidates = ["snmpwalk", "snmpwalk.exe", "SnmpWalk.exe", "SnmpWalk"]
        snmpsoft = set()

        for candidate in candidates:
            if shutil.which(candidate) is None:
                continue
            try:
                probe = subprocess.run(
                    [candidate], capture_output=True, text=True, timeout=SNMPWALK_DETECT_TIMEOUT
                )
                if "SnmpSoft" in ((probe.stdout or "") + (probe.stderr or "")):
                    snmpsoft.add(candidate)
            except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
                pass
        if snmpsoft and "snmpsoft" not in _BACKENDS_ANNOUNCED:
            _BACKENDS_ANNOUNCED.add("snmpsoft")
            print(f"      SnmpSoft snmpwalk found ({', '.join(sorted(snmpsoft))}); not used, because it takes "
                  "passphrases on the command line.", file=sys.stderr)

        for candidate in candidates:
            if shutil.which(candidate) is None or candidate in snmpsoft:
                continue
            try:
                probe = subprocess.run(
                    [candidate, "--help"],
                    capture_output=True,
                    text=True,
                    timeout=SNMPWALK_HELP_TIMEOUT,
                )
                output = (probe.stdout or "") + (probe.stderr or "")
                if "NET-SNMP" in output or "snmpwalk" in output.lower():
                    return ("netsnmp", candidate)
            except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
                pass

        try:
            import pysnmp  # noqa: F401
            return ("pysnmp", None)
        except ImportError:
            return (None, None)

    def _install_snmpwalk(self) -> bool:
        """Ask to install Net-SNMP on Linux/macOS; Windows always uses pysnmp."""
        if threading.current_thread() is not threading.main_thread():
            print_error(
                "E16",
                "Walk worker cannot install tools",
                "Install pysnmp or Net-SNMP on the main thread first (menu D / pip).",
            )
            return False
        system = platform.system()
        native_ok = False
        try:
            if system in ("Linux", "Darwin"):
                # prompt_yes asks again on a typo instead of reading it as No.
                if prompt_yes("      Install Net-SNMP via the system package manager? [Y/n]: ", default_yes=True):
                    print("      Attempting to install Net-SNMP...", file=sys.stderr)
                    if system == "Linux":
                        native_ok = self._install_snmpwalk_linux()
                    else:
                        native_ok = self._install_snmpwalk_macos()
                else:
                    print("      Skipping native Net-SNMP install.", file=sys.stderr)
            elif system == "Windows":
                print(
                    "      Windows: no safe automatic Net-SNMP installer. "
                    "Falling back to pysnmp.",
                    file=sys.stderr,
                )
            else:
                print(f"      Unsupported platform: {system}", file=sys.stderr)
        except Exception as exc:
            print(f"      Native installation attempt failed: {exc}", file=sys.stderr)

        if native_ok:
            return True
        print("      Installing pysnmp via pip...", file=sys.stderr)
        return self._install_pysnmp()

    def _install_snmpwalk_linux(self) -> bool:
        """Net-SNMP from the system package manager, only after the operator said yes. Every call has a timeout."""
        if shutil.which("apt-get"):
            print("      Detected Debian/Ubuntu. Installing via apt-get...", file=sys.stderr)
            subprocess.run(["sudo", "apt-get", "update", "-qq"], check=False, timeout=PKG_INSTALL_TIMEOUT)
            subprocess.run(["sudo", "apt-get", "install", "-y", "snmp"], check=True, timeout=PKG_INSTALL_TIMEOUT)
        elif shutil.which("dnf"):
            print("      Detected Fedora/RHEL. Installing via dnf...", file=sys.stderr)
            subprocess.run(["sudo", "dnf", "install", "-y", "net-snmp-utils"], check=True, timeout=PKG_INSTALL_TIMEOUT)
        elif shutil.which("yum"):
            print("      Detected RHEL/CentOS. Installing via yum...", file=sys.stderr)
            subprocess.run(["sudo", "yum", "install", "-y", "net-snmp-utils"], check=True, timeout=PKG_INSTALL_TIMEOUT)
        else:
            print("      No supported package manager found (apt-get/dnf/yum).", file=sys.stderr)
            return False
        return self._detect_snmpwalk()[0] is not None

    def _install_snmpwalk_macos(self) -> bool:
        """Net-SNMP from Homebrew, only after the operator said yes."""
        print("      Detected macOS. Installing via Homebrew...", file=sys.stderr)
        subprocess.run(["brew", "install", "net-snmp"], check=True, timeout=PKG_INSTALL_TIMEOUT)
        return self._detect_snmpwalk()[0] is not None

    def _install_pysnmp(self) -> bool:
        """pysnmp from the pinned vendor set first, then the pinned online install. The fallback when no native walk tool is available."""
        if install_from_vendor("pysnmp"):
            return self._detect_snmpwalk()[0] is not None
        try:
            from core.vendor import upgrade_vendor_packages

            upgrade_vendor_packages()
        except subprocess.CalledProcessError as exc:
            stderr = (exc.stderr or "").strip()[:WALK_ERROR_PREVIEW]
            print(f"      pip install pysnmp failed (rc={exc.returncode}): {stderr}", file=sys.stderr)
            return False
        except subprocess.TimeoutExpired:
            print("      pip install pysnmp timed out.", file=sys.stderr)
            return False
        return self._detect_snmpwalk()[0] is not None

    def _usm(self, engine_id: Optional[str] = None):
        """pysnmp USM protocol objects for this walk's user (the same table as createUser), plus the engine ID when known."""
        no_auth = _pysnmp_object("usmNoAuthProtocol", _NO_AUTH_OID)
        no_priv = _pysnmp_object("usmNoPrivProtocol", _NO_PRIV_OID)
        kwargs = {
            "authProtocol": no_auth if self._level == "noauth" else _pysnmp_object(*AUTH_PROTOCOLS[self._auth]["pysnmp"]),
            "privProtocol": _pysnmp_object(*PRIV_PROTOCOLS[self._priv]["pysnmp"]) if self._level == "priv" else no_priv,
        }
        if engine_id:
            hex_id = engine_id[2:] if engine_id.lower().startswith("0x") else engine_id
            try:
                from pysnmp.proto.rfc1902 import OctetString
                kwargs["securityEngineId"] = OctetString(hexValue=hex_id)
            except (ImportError, ValueError, TypeError):
                pass
        return kwargs

    def _usm_keys(self, auth: str, priv: str) -> tuple:
        """The passphrases pysnmp gets for this level: none for noauth, auth only for auth."""
        if self._level == "noauth":
            return ()
        return (auth,) if self._level == "auth" else (auth, priv)

    def _validate_snmp_walk_pysnmp(
        self, ip: str, user: str, auth: str, priv: str, engine_id: Optional[str] = None
    ) -> bool:
        """pysnmp walk of this call's OID at the user's level. Used on Windows and when Net-SNMP is missing."""
        try:
            from pysnmp.hlapi.v3arch.asyncio import (
                ContextData,
                ObjectIdentity,
                ObjectType,
                SnmpEngine,
                UdpTransportTarget,
                UsmUserData,
                walk_cmd,
            )
        except ImportError:
            try:
                from pysnmp.hlapi import (
                    ContextData,
                    ObjectIdentity,
                    ObjectType,
                    SnmpEngine,
                    UdpTransportTarget,
                    UsmUserData,
                    nextCmd,
                )
            except ImportError:
                print("      pysnmp library not available.", file=sys.stderr)
                return False
            for (errorIndication, errorStatus, errorIndex, varBinds) in nextCmd(
                SnmpEngine(),
                UsmUserData(user, *self._usm_keys(auth, priv), **self._usm(engine_id)),
                UdpTransportTarget(
                    (ip, DEFAULT_SNMP_PORT),
                    timeout=SNMPWALK_PROBE_TIMEOUT,
                    retries=SNMPWALK_RETRIES,
                ),
                ContextData(),
                ObjectType(ObjectIdentity(self._oid)),
                lexicographicMode=False,
            ):
                if errorIndication:
                    self._set_walk_error(f"SNMP walk (pysnmp): {errorIndication}")
                    return False
                if errorStatus:
                    self._set_walk_error(
                        f"SNMP walk (pysnmp): {errorStatus.prettyPrint()}"
                    )
                    return False
                return self._varbind_in_subtree(varBinds)
            self._set_walk_error(f"SNMP walk got no answer under .{self._oid} (outside the user's view, or not on this box)")
            return False

        async def _async_walk():
            """pysnmp 7 is async only; this wraps one bounded walk (timeout and retries from config) so a dead UDP port cannot hang."""
            transport = await UdpTransportTarget.create(
                (ip, DEFAULT_SNMP_PORT),
                timeout=SNMPWALK_PROBE_TIMEOUT,
                retries=SNMPWALK_RETRIES,
            )
            engine = SnmpEngine()
            agen = walk_cmd(
                engine,
                UsmUserData(user, *self._usm_keys(auth, priv), **self._usm(engine_id)),
                transport,
                ContextData(),
                ObjectType(ObjectIdentity(self._oid)),
                # Stay inside the subtree: without this the walk runs on past a
                # view's edge and any later OID counted as an answer.
                lexicographicMode=False,
            )
            try:
                async for (errorIndication, errorStatus, errorIndex, varBinds) in agen:
                    if errorIndication:
                        self._set_walk_error(f"SNMP walk (pysnmp): {errorIndication}")
                        return False
                    if errorStatus:
                        self._set_walk_error(
                            f"SNMP walk (pysnmp): {errorStatus.prettyPrint()}"
                        )
                        return False
                    return self._varbind_in_subtree(varBinds)
                self._set_walk_error(f"SNMP walk got no answer under .{self._oid} (outside the user's view, or not on this box)")
                return False
            finally:
                try:
                    await agen.aclose()
                except Exception:
                    pass
                dispatcher = getattr(engine, "transport_dispatcher", None) or getattr(
                    engine, "transportDispatcher", None
                )
                if dispatcher is not None:
                    for name in ("close_dispatcher", "closeDispatcher"):
                        closer = getattr(dispatcher, name, None)
                        if closer:
                            try:
                                closer()
                            except Exception:
                                pass
                            break

        try:
            loop = asyncio.new_event_loop()
            try:
                budget = SNMPWALK_TIMEOUT * (1 + SNMPWALK_RETRIES)
                return loop.run_until_complete(
                    asyncio.wait_for(_async_walk(), timeout=budget)
                )
            except asyncio.TimeoutError:
                self._set_walk_error(
                    f"SNMP walk (pysnmp): timed out after {SNMPWALK_TIMEOUT}s"
                )
                return False
            finally:
                pending = asyncio.all_tasks(loop)
                for task in pending:
                    task.cancel()
                if pending:
                    loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
                loop.close()
        except Exception as exc:
            self._set_walk_error(f"SNMP walk (pysnmp) encountered an error: {exc}")
            return False


def walk_users(target: Any, users: Sequence[Any], *, stop_on_usm: bool = True) -> List[str]:
    """Walk one box as each SNMP user (its algorithms, its walk OID); returns "name (.oid): reason" for each user that failed.

    Shared by menu 1 step 8 and menu 2, so both check every user the same way.
    The engine ID, when this run read it, lets the walk skip discovery. One
    validator per user: a validator holds one walk's settings. The reason is
    SNMPValidator.last_error, so the FAILED line says why without DEBUG.
    stop_on_usm: see SNMPValidator.validate_snmp_walk (menu 1 passes False).
    """
    failed: List[str] = []
    for user in users:
        validator = SNMPValidator()
        ok = validator.validate_snmp_walk(
            target.walk_endpoints(), user.name, user.auth, user.priv,
            engine_id=target.engine_id or None, label=f"{target.label()} {user.name}",
            auth_protocol=user.auth_name, priv_protocol=user.priv_name, oid=user.walk_oid(),
            stop_on_usm=stop_on_usm, level=getattr(user, "level", "priv"),
        )
        if not ok:
            why = validator.last_error
            failed.append(f"{user.name} (.{user.walk_oid()})" + (f": {why}" if why else ""))
    # print(f"DEBUG walk {target.label()}: users={len(users)} failed={failed}")
    return failed
