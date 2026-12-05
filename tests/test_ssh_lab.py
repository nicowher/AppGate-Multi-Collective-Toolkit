"""SSH host keys in LAB_MODE: accepted without Python warnings, a changed key never refused.

Temporary files and scripted input only; no Controller or SSH host.
"""
import io
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "app"))



class SshLabPolicyTests(unittest.TestCase):
    """LAB_MODE host-key policy."""

    def test_lab_policy_no_python_warning(self) -> None:
        """LAB_MODE accepts a new key without warnings.warn (no library path in the console)."""
        import warnings

        import paramiko
        from ssh import client as sc

        key = paramiko.RSAKey.generate(2048)
        with warnings.catch_warnings(record=True) as seen, mock.patch("sys.stderr", io.StringIO()):
            warnings.simplefilter("always")
            sc._LabHostKeyPolicy().missing_host_key(None, "box.example", key)
        self.assertEqual(seen, [])

    def test_lab_policy_accepts_changed_key(self) -> None:
        """Lab mode never loads the store into the client and never refuses a changed key."""
        import paramiko
        from ssh import client as sc

        client = paramiko.SSHClient()
        session = sc.SSHSession("cz", "pw")
        with mock.patch.object(sc, "SSH_STRICT_HOST_KEY", False), \
                mock.patch.object(client, "load_host_keys", side_effect=AssertionError("loaded")):
            session._apply_host_key_policy(client)
        key = paramiko.RSAKey.generate(2048)
        other = paramiko.RSAKey.generate(2048)
        err = io.StringIO()
        with mock.patch.object(sc, "DEBUG", True), mock.patch.object(sc, "_stored_host_key", lambda h, k: other), \
                mock.patch.object(sc, "_any_stored_key", lambda h: other), mock.patch("sys.stderr", err):
            sc._LabHostKeyPolicy().missing_host_key(None, "box.example", key)
        self.assertIn("a changed host key", err.getvalue())
        err = io.StringIO()
        with mock.patch.object(sc, "DEBUG", True), mock.patch.object(sc, "_stored_host_key", lambda h, k: key), \
                mock.patch.object(sc, "_any_stored_key", lambda h: key), mock.patch("sys.stderr", err):
            sc._LabHostKeyPolicy().missing_host_key(None, "box.example", key)
        self.assertEqual(err.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
