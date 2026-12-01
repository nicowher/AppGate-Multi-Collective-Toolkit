"""Step 5: RFC 3414 USM key localization (in-process, no external binary).

Lives in ``core/`` — used by ``tools/snmp_credentials.py``, not by the API.

Why localize at all: net-snmp createUser with -l expects Kul (localized key),
not the human passphrase. Kul is bound to that appliance's engine ID, so the
same password yields different hex on every box — required for multi-appliance.

For each passphrase (auth, then priv):

  1. Reject short passphrases (DISA/CNSA floor via SNMP_MIN_PASSPHRASE_LEN)
  2. Expand passphrase to 1 MiB (RFC 3414)
  3. Ku  = H(expanded)
  4. Kul = H(Ku || engineID || Ku)  ← hex stored in createUser

H is the SNMP user's own auth hash (default SHA-512); MD5/SHA-1 only for a user the model
accepted under LAB_MODE (allow_weak). Walks still use the
original passphrases; only the agent stores Kul.
"""
import hashlib
import sys
from typing import Any, Dict

from config import (
    ALLOWED_HASH_ALGOS,
    DEBUG,
    ENGINE_ID_MAX_OCTETS,
    ENGINE_ID_MIN_OCTETS,
    RFC3414_KDF_LEN,
    SNMP_MIN_PASSPHRASE_LEN,
    SNMP_MIN_PASSPHRASE_LEN_LAB,
)

HASH_HEX_LEN = {
    "md5": 32,
    "sha1": 40,
    "sha224": 56,
    "sha256": 64,
    "sha384": 96,
    "sha512": 128,
}
# Localization hashes allowed only when the user's protocol is a LAB_MODE one
# (core.snmp_model checks LAB_MODE before a user reaches this file).
WEAK_HASH_ALGOS = ("md5", "sha1")
# SHA-224 is not in config.ALLOWED_HASH_ALGOS (a config.py from before it would
# refuse it); it is CNSA-acceptable for SNMP and SolarWinds offers it.
EXTRA_HASH_ALGOS = ("sha224",)


def _default_hash() -> str:
    """hashlib name for config.py's SNMP_AUTH_PROTOCOL (SHA512 -> sha512), from the one algorithm table."""
    from config import SNMP_AUTH_PROTOCOL
    from core.snmp_model import AUTH_PROTOCOLS, canonical_auth

    return AUTH_PROTOCOLS.get(canonical_auth(SNMP_AUTH_PROTOCOL), AUTH_PROTOCOLS["SHA512"])["hash"]


class SNMPHashGenerator:
    """RFC 3414 key localization in-process, so passphrases never go to a remote command line."""
    def generate_hashes(
        self,
        user: str,
        auth: str,
        priv: str,
        engine_id: str,
        hash_algo: str = "",
        priv_bytes: int = 32,
        allow_weak: bool = False,
    ) -> Dict[str, Any]:
        """Step 5: localize *auth* and *priv* against *engine_id*.

        DISA/CNSA floor is SNMP_MIN_PASSPHRASE_LEN (15 when LAB_MODE is off).
        RFC 3414 math still allows 8 in _localize (known test vectors).
        priv_bytes: how much of the localized priv key the cipher uses (AES-256
        32, AES-192 24, AES-128 and DES 16). allow_weak: MD5 / SHA-1, for a
        user the model already accepted under LAB_MODE.
        """
        # No hash given: the one that belongs to config.py's default auth protocol.
        algo = (hash_algo or _default_hash()).lower()
        allowed = tuple(ALLOWED_HASH_ALGOS) + EXTRA_HASH_ALGOS + (WEAK_HASH_ALGOS if allow_weak else ())
        if algo not in allowed or algo not in HASH_HEX_LEN:
            raise ValueError(
                f"Hash algorithm {hash_algo!r} is not allowed. "
                f"CNSA 2.0 / DISA require one of: {', '.join(ALLOWED_HASH_ALGOS)}"
            )
        # print(f"DEBUG step5: user={user!r} algo={algo} engine_len={len(engine_id or '')}")
        if DEBUG:
            print(
                f"      DEBUG step5: localizing {user!r} with {algo} "
                f"(engine_id {len(engine_id or '')} hex chars)",
                file=sys.stderr,
            )
        for secret in (auth, priv):
            if not secret or len(secret) < SNMP_MIN_PASSPHRASE_LEN:
                raise ValueError(
                    f"SNMP passphrase must be at least {SNMP_MIN_PASSPHRASE_LEN} characters"
                )
        if HASH_HEX_LEN[algo] < 2 * priv_bytes:
            # No key extension here: vendors do it differently (the model refuses these pairs too).
            raise ValueError(f"{algo} keys are too short for a {priv_bytes}-byte privacy key")
        auth_hash = self._localize(auth, engine_id, algo)
        # The cipher uses the first priv_bytes of Kul; the rest of a longer Kul is not a key.
        priv_hash = self._localize(priv, engine_id, algo)[: 2 * priv_bytes]
        # Said once per box before; the step result line says it now.
        # print("      DEBUG hashgen: localized in-process (RFC 3414).", file=sys.stderr)
        data = {
            "user": user,
            "engine": engine_id,
            "hashes": {"auth": auth_hash, "priv": priv_hash},
        }
        return self._check_lengths(data, algo, priv_bytes)

    @staticmethod
    def _localize(passphrase: str, engine_id: str, hash_algo: str) -> str:
        """Passphrase to localized key (Kul) for one engine ID. The lab floor is the absolute minimum here; the STIG floor is checked by the caller."""
        if not passphrase or len(passphrase) < SNMP_MIN_PASSPHRASE_LEN_LAB:
            raise ValueError(
                f"SNMP passphrase must be at least {SNMP_MIN_PASSPHRASE_LEN_LAB} characters (RFC 3414)"
            )
        digest = getattr(hashlib, hash_algo)
        # Username is not an input to Kul (RFC 3414). Repeat passphrase octets to 1 MiB → Ku.
        pw = passphrase.encode("utf-8")
        expanded = (pw * ((RFC3414_KDF_LEN // len(pw)) + 1))[:RFC3414_KDF_LEN]
        ku = digest(expanded).digest()
        engine = _engine_id_bytes(engine_id)
        # Localized key Kul = H(Ku || engineID || Ku).
        return digest(ku + engine + ku).hexdigest()

    @staticmethod
    def _check_lengths(data: Dict[str, Any], hash_algo: str, priv_bytes: int = 32) -> Dict[str, Any]:
        """Refuse a key of the wrong size before it is written into snmpd.conf (AES-256 privacy: 32 bytes, 64 hex)."""
        expected = {"auth": HASH_HEX_LEN[hash_algo], "priv": 2 * priv_bytes}
        for key, expected_len in expected.items():
            value = data.get("hashes", {}).get(key)
            if value and len(value) != expected_len:
                raise RuntimeError(
                    f"hash returned {key} length {len(value)} "
                    f"for {hash_algo} (expected {expected_len})."
                )
        return data


def _engine_id_bytes(engine_id: str) -> bytes:
    """Parse an SNMP engine ID. Reject empty / odd / non-hex / out-of-range (RFC 3411)."""
    hex_id = (engine_id or "").strip()
    if hex_id.lower().startswith("0x"):
        hex_id = hex_id[2:]
    if not hex_id or len(hex_id) % 2:
        # The value is left out: engine IDs stay off the console and out of reports unless DEBUG.
        # print(f"DEBUG hashgen: bad engine ID length={len(hex_id)}")
        raise ValueError(f"Invalid SNMP engine ID (empty or odd-length hex, {len(hex_id)} characters)")
    try:
        raw = bytes.fromhex(hex_id)
    except ValueError as exc:
        raise ValueError(f"Invalid SNMP engine ID (not hex, {len(hex_id)} characters)") from exc
    if not (ENGINE_ID_MIN_OCTETS <= len(raw) <= ENGINE_ID_MAX_OCTETS):
        raise ValueError(
            f"SNMP engine ID length {len(raw)} octets is outside RFC 3411 "
            f"range {ENGINE_ID_MIN_OCTETS}-{ENGINE_ID_MAX_OCTETS}"
        )
    return raw
