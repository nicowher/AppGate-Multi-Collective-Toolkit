"""SNMP walk failure reasons and early stop, and menu 1's engineIDType pin skip.

Mocked backends only; no Controller, SSH host or SNMP agent is contacted.
"""
import io
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "app"))

from core import snmp_validate as sv  # noqa: E402


class WalkReasonTests(unittest.TestCase):
    """A failed walk says why, with a plain hint for known SNMPv3 answers."""

    def test_hints(self) -> None:
        self.assertIn("not set up on the box", sv.describe_walk_error("SNMP walk (pysnmp): Unknown USM user"))
        self.assertIn("auth passphrase", sv.describe_walk_error("SNMP walk (pysnmp): Wrong SNMP PDU digest"))
        self.assertIn("priv passphrase", sv.walk_hint("Ciphering services not available or ciphertext is broken"))
        self.assertEqual(sv.walk_hint("SNMP walk timed out after 5s"), "")
        self.assertEqual(sv.describe_walk_error("SNMP walk timed out after 5s"), "SNMP walk timed out after 5s")
        self.assertEqual(sv.describe_walk_error(""), "")


class WalkStopTests(unittest.TestCase):
    """A definite SNMPv3 answer ends the walk for that user unless the caller keeps retrying."""

    def _walk(self, error: str, stop: bool):
        calls = []
        v = sv.SNMPValidator()

        def fake_pysnmp(ip, *_a, **_k):
            calls.append(ip)
            v._set_walk_error(error)
            return False

        # Example names do not resolve, and the walk now skips a name that does not; make it resolve.
        with mock.patch.object(v, "_cached_detect", lambda: ("pysnmp", None)), \
                mock.patch.object(sv, "lookup_addresses", lambda name, timeout: ["192.0.2.9"]), \
                mock.patch.object(v, "_validate_snmp_walk_pysnmp", fake_pysnmp), \
                mock.patch.object(sv.time, "sleep", lambda *_: None), \
                mock.patch("sys.stderr", io.StringIO()):
            ok = v.validate_snmp_walk(["box.example.com", "192.0.2.5"], "u", "a" * 16, "p" * 16, stop_on_usm=stop)
        return ok, calls, v.last_error

    def test_usm_answer_stops_at_once(self) -> None:
        ok, calls, why = self._walk("SNMP walk (pysnmp): Unknown USM user", True)
        self.assertFalse(ok)
        self.assertEqual(calls, ["box.example.com"])
        self.assertIn("not set up on the box", why)

    def test_menu1_keeps_retrying(self) -> None:
        _ok, calls, _why = self._walk("SNMP walk (pysnmp): Unknown USM user", False)
        self.assertEqual(len(calls), sv.WALK_FQDN_ATTEMPTS + sv.WALK_IP_ATTEMPTS)

    def test_timeout_keeps_retrying(self) -> None:
        _ok, calls, why = self._walk("SNMP walk (pysnmp): timed out after 5s", True)
        self.assertEqual(len(calls), sv.WALK_FQDN_ATTEMPTS + sv.WALK_IP_ATTEMPTS)
        self.assertEqual(why, "timed out after 5s")

    def test_walk_users_carries_reason(self) -> None:
        user = type("U", (), {"name": "SW", "auth": "a", "priv": "p", "auth_name": "", "priv_name": "",
                              "walk_oid": lambda s: "1.3.6.1.2.1.1"})()
        target = type("T", (), {"walk_endpoints": lambda s: ["192.0.2.5"], "engine_id": "", "label": lambda s: "1.box"})()

        def fake(self, *_a, **_k):
            self._last_walk_error = "SNMP walk (pysnmp): Unknown USM user"
            return False

        with mock.patch.object(sv.SNMPValidator, "validate_snmp_walk", fake):
            failed = sv.walk_users(target, [user])
        self.assertEqual(failed, ["SW (.1.3.6.1.2.1.1): Unknown USM user (this user is not set up on the box)"])


class PinSkipTests(unittest.TestCase):
    """Step 3 sends no PUT, and step 4 no restart, when engineIDType 3 is already the only pin."""

    @staticmethod
    def _appliance(conf: str, enabled: bool = True):
        return {"id": "a1", "snmpServer": {"enabled": enabled, "snmpd.conf": conf}}

    def test_pinned_check(self) -> None:
        from api.snmp import SnmpMixin

        pinned = SnmpMixin._engine_type_pinned
        self.assertTrue(pinned(self._appliance("createUser x\nengineIDType 3")))
        self.assertTrue(pinned(self._appliance("  engineIDType   3  ")))
        self.assertFalse(pinned(self._appliance("createUser x")))
        self.assertFalse(pinned(self._appliance("engineIDType 3", enabled=False)))
        self.assertFalse(pinned(self._appliance("engineIDType 1")))
        self.assertFalse(pinned(self._appliance("engineIDType 3\nexactEngineID 0x80001f88")))
        self.assertFalse(pinned(self._appliance("engineIDType 3\nengineIDType 3")))
        self.assertFalse(pinned({"id": "a1"}))

    def test_ensure_skips_put_when_pinned(self) -> None:
        from api.snmp import SnmpMixin

        client = SnmpMixin()
        puts = []
        client._get_appliance = lambda aid: self._appliance("engineIDType 3")
        client._put_snmpd_conf = lambda *a, **k: puts.append(a)
        self.assertFalse(client.ensure_engine_id_type3("a1"))
        self.assertEqual(puts, [])
        client._get_appliance = lambda aid: self._appliance("createUser x")
        self.assertTrue(client.ensure_engine_id_type3("a1"))
        self.assertEqual(len(puts), 1)

    def test_stale_engine_restarts_once(self) -> None:
        from ssh import engine as eng

        fetcher = eng.SNMPEngineFetcher("cz", "pw")
        restarts = []
        reads = iter(["oldEngineID 0x80001f8801aabbccdd", "oldEngineID 0x80001f8803bc241185d498"])
        with mock.patch.object(fetcher, "_restart_snmpd", lambda c: restarts.append(1) or True), \
                mock.patch.object(fetcher, "_sudo", lambda *a, **k: next(reads)), \
                mock.patch.object(fetcher, "_read_iface_mac", lambda c: "bc:24:11:85:d4:98"), \
                mock.patch.object(eng.time, "sleep", lambda *_: None), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            got = fetcher._configure_and_read_engine_id(object(), restart_snmpd=False, restart_if_stale=True)
        self.assertEqual(got, "80001f8803bc241185d498")
        self.assertEqual(restarts, [1])

    def test_current_engine_no_restart(self) -> None:
        from ssh import engine as eng

        fetcher = eng.SNMPEngineFetcher("cz", "pw")
        restarts = []
        with mock.patch.object(fetcher, "_restart_snmpd", lambda c: restarts.append(1) or True), \
                mock.patch.object(fetcher, "_sudo", lambda *a, **k: "oldEngineID 0x80001f8803bc241185d498"), \
                mock.patch.object(fetcher, "_read_iface_mac", lambda c: "bc:24:11:85:d4:98"), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            got = fetcher._configure_and_read_engine_id(object(), restart_snmpd=False, restart_if_stale=True)
        self.assertEqual(got, "80001f8803bc241185d498")
        self.assertEqual(restarts, [])


if __name__ == "__main__":
    unittest.main()
