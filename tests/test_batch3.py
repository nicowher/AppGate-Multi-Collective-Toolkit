"""Third batch: menu 4 save, SSH drop mid-step, per-server NTP verify, walk at the user's level.

Local only; nothing is contacted.
"""
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "app"))


class Menu4SaveTests(unittest.TestCase):
    """Menu 4 saves through the shared writer: owner-only file and a backup of the old one."""

    def test_backup_and_private(self) -> None:
        from core.inventory import STATUS_OK, Target
        from tools import cz_password as cz
        import tools.credentials.rules as rules

        from core.fileperm import restrict_to_owner

        folder = tempfile.mkdtemp()
        restrict_to_owner(folder, directory=True)  # the shared writer checks the file like the load does
        try:
            path = os.path.join(folder, "credentials.json")
            backups = os.path.join(folder, "backups")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"ssh_password": "old", "ssh_password_new": "NEW", "collectives": [{"fqdn": "a.example"}]}, fh)
            box = Target(appliance_id="a1", hostname="a1", collective=1)
            box.status = STATUS_OK
            cols = [{"index": "1", "fqdn": "a.example", "ssh_password_new": "NEW"}]
            with mock.patch.object(cz, "CREDENTIALS_PATH", path), \
                    mock.patch.object(rules, "BACKUP_FOLDER", backups), \
                    mock.patch("sys.stderr", io.StringIO()):
                cz._save_passwords({}, cols, [box], [box])
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh)["collectives"][0]["ssh_password"], "NEW")
            self.assertEqual(len(os.listdir(backups)), 1)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode) & 0o077, 0)
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class DropMidStepTests(unittest.TestCase):
    """A session that drops after the work started fails the box; the next address does not run it again."""

    def test_no_second_run(self) -> None:
        import ssh.client as sc

        calls = []

        def _work(client):
            calls.append(1)
            raise OSError("connection reset")

        fake = mock.MagicMock()
        session = sc.SSHSession("cz", "pw")
        with mock.patch.object(sc.paramiko, "SSHClient", lambda: fake), \
                mock.patch.object(sc, "_negotiated_ssh", lambda t: ""), \
                mock.patch.object(session, "_apply_host_key_policy", lambda c: None), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(ValueError) as cm:
                session._with_ssh_endpoints(["192.0.2.1", "192.0.2.2"], _work, error="step failed")
        self.assertEqual(len(calls), 1)
        self.assertIn("dropped mid-step", str(cm.exception))


class NtpPerServerTests(unittest.TestCase):
    """Each server is judged on its own output; a keyed server needs authenticated replies."""

    SYNC = "Remote address  : {h}\nLeap status     : Normal\nStratum         : 2\nAuthenticated   : {a}\nTotal valid RX  : {rx}\n"

    def test_keyed_needs_auth(self) -> None:
        from tools.ntp import _server_verified

        keyed = {"hostname": "ntp1.example", "key": "k", "keyType": "SHA256", "keyNo": "1"}
        plain = {"hostname": "ntp2.example"}
        self.assertTrue(_server_verified(self.SYNC.format(h="ntp2.example", a="no", rx=0), plain))
        good = self.SYNC.format(h="ntp1.example", a="yes", rx=4)
        bad = self.SYNC.format(h="ntp1.example", a="no", rx=4)
        self.assertTrue(_server_verified(good, keyed))
        self.assertFalse(_server_verified(bad, keyed))
        self.assertFalse(_server_verified(self.SYNC.format(h="other.example", a="yes", rx=4), plain))


class WalkLevelTests(unittest.TestCase):
    """The walk asks for the user's level and writes only the keys that level uses."""

    def _conf(self, level: str) -> tuple:
        from core import snmp_validate as sv

        seen = {}

        def _run(cmd, **kw):
            conf_dir = kw["env"]["SNMPCONFPATH"]
            with open(os.path.join(conf_dir, "snmp.conf"), encoding="utf-8") as fh:
                seen["conf"] = fh.read()
            seen["cmd"] = cmd
            return mock.MagicMock(returncode=0, stdout="", stderr="")

        v = sv.SNMPValidator()
        v._level = level
        with mock.patch.object(sv.subprocess, "run", _run):
            v._snmpwalk_with_conf("snmpwalk", "192.0.2.1", "SW", "authpass", "privpass")
        return seen["conf"], seen["cmd"], v

    def test_levels(self) -> None:
        conf, cmd, v = self._conf("priv")
        self.assertIn("defSecurityLevel authPriv", conf)
        self.assertIn("privpass", conf)
        self.assertEqual(cmd[cmd.index("-l") + 1], "authPriv")
        self.assertEqual(v._usm_keys("a", "p"), ("a", "p"))

        conf, cmd, v = self._conf("auth")
        self.assertIn("defSecurityLevel authNoPriv", conf)
        self.assertIn("authpass", conf)
        self.assertNotIn("privpass", conf)
        self.assertEqual(cmd[cmd.index("-l") + 1], "authNoPriv")
        self.assertEqual(v._usm_keys("a", "p"), ("a",))

        conf, cmd, v = self._conf("noauth")
        self.assertNotIn("authpass", conf)
        self.assertEqual(cmd[cmd.index("-l") + 1], "noAuthNoPriv")
        self.assertEqual(v._usm_keys("a", "p"), ())

    def test_unknown_level_is_priv(self) -> None:
        from core import snmp_validate as sv

        v = sv.SNMPValidator()
        with mock.patch.object(v, "_validate_snmp_walk_one", lambda *a, **k: True):
            v.validate_snmp_walk("192.0.2.1", "SW", "a", "p", level="bogus")
        self.assertEqual(v._level, "priv")


if __name__ == "__main__":
    unittest.main()
