"""Second batch: harden verdict, SSH retry budget, createUser match, prompt cancels, Replace backup lines, menu D pin.

Local only; nothing is contacted.
"""
import io
import json
import os
import shutil
import re
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "app"))


class HardenVerdictTests(unittest.TestCase):
    """The script's restart-skip marker decides "already hardened"."""

    def test_verdict(self) -> None:
        from tools.acas import _already_hardened

        self.assertTrue(_already_hardened("STEP_CZCONFIG_NOPASSWD_ALREADY\nSTEP_IPTABLES_ALREADY iptables\nSTEP_CZCONFIGD_RESTART_SKIP\n"))
        self.assertFalse(_already_hardened("STEP_CZCONFIG_NOPASSWD_FALSE\nSTEP_IPTABLES_ALREADY iptables\nSTEP_CZCONFIGD_RESTART\n"))
        self.assertFalse(_already_hardened("STEP_CZCONFIG_NOPASSWD_FALSE\nSTEP_CZCONFIGD_RESTART_SKIP\n"))


class AuthBudgetTests(unittest.TestCase):
    """Each menu run starts with a fresh wrong-password budget."""

    def test_pool_resets_counter(self) -> None:
        from ssh import client

        client._auth_failures = client.SSH_AUTH_FAIL_CAP
        self.assertFalse(client._auth_retry_allowed())
        # The pool loads and saves the recent-connection file; keep it out of the real reports/.
        folder = tempfile.mkdtemp()
        try:
            with mock.patch.object(client, "_CONN_FILE", os.path.join(folder, "ssh-recent.json")):
                with client.ssh_session_pool():
                    self.assertTrue(client._auth_retry_allowed())
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class CreateUserMatchTests(unittest.TestCase):
    """Removing user SW keeps the createUser line of SW-2 and SW.ro."""

    def test_api_strip(self) -> None:
        from api.snmp import SnmpMixin

        conf = "createUser SW SHA-512 -l 0xaa AES -l 0xbb\ncreateUser SW-2 SHA-512 x\ncreateUser SW.ro SHA x\nrouser SW priv"
        client = SnmpMixin()
        sent = []
        client._get_appliance = lambda aid: {"id": "a1", "snmpServer": {"enabled": True, "snmpd.conf": conf}}
        client._put_snmpd_conf = lambda appl, text, enabled: sent.append(text)
        client.strip_localized_keys(["SW"], appliance_id="a1")
        self.assertEqual(sent[0].splitlines(), ["createUser SW-2 SHA-512 x", "createUser SW.ro SHA x", "rouser SW priv"])

    def test_ssh_patterns(self) -> None:
        """The step 7 sed ends the name with whitespace or end of line, not a word boundary."""
        import ssh.engine as eng

        sent = []
        fetcher = eng.SNMPEngineFetcher("cz", "pw")
        with mock.patch.object(fetcher, "_with_ssh_endpoints", lambda host, fn, error="": fn(object())), \
                mock.patch.object(fetcher, "_stop_snmpd", lambda c: True), \
                mock.patch.object(fetcher, "_start_snmpd", lambda c: True), \
                mock.patch.object(fetcher, "_sudo", lambda c, cmd, check=True: sent.append(cmd) or ""), \
                mock.patch.object(eng.time, "sleep", lambda *_: None), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            fetcher.purge_persistent_users("192.0.2.5", [("SW", "")])
        sed = [c for c in sent if c.startswith("sed -i '/createUser")]
        self.assertTrue(sed)
        for cmd in sed:
            self.assertIn(r"SW\([[:space:]]\|$\)/d", cmd)
            self.assertNotIn(r"SW\b", cmd)


class PromptCancelTests(unittest.TestCase):
    """Q cancels the NTP hostname and scope prompts; an unknown collective is asked again."""

    def test_ntp_q(self) -> None:
        from core import prompts

        with mock.patch.object(prompts, "resolve_ntp_servers", lambda c, k: []), \
                mock.patch("builtins.input", lambda _p="": "q"), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                prompts.ensure_ntp_servers({"index": 1}, {})
        self.assertEqual(cm.exception.code, 0)

    def test_scope_q(self) -> None:
        from core import prompts

        with mock.patch("builtins.input", lambda _p="": "Q"), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(SystemExit):
                prompts._prompt_cred_scope(2)


class BackupLinesTests(unittest.TestCase):
    """A Replace backup keeps snmpd.conf lines with keys and communities hidden."""

    def test_lines(self) -> None:
        from core import reports

        body = {"id": "a1", "name": "box", "snmpServer": {"enabled": True, "snmpd.conf":
                "createUser SW SHA-512 -l 0xdeadbeef AES -l 0xfeed\nrocommunity s3cret 192.0.2.0/24\nsysLocation lab\n"}}
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(reports, "_replaced_run_dir", tmp):
            reports.write_replaced_snapshot("snmp", "box", body, only=("snmpServer.snmpd.conf", "snmpServer.enabled"))
            with open(os.path.join(tmp, "snmp-box.json"), encoding="utf-8") as fh:
                text = fh.read()
        data = json.loads(text)
        lines = data["snmpServer"]["snmpd_conf_lines (keys and communities hidden)"]
        self.assertEqual(lines, ["createUser SW (keys hidden)", "rocommunity (community hidden)", "sysLocation lab"])
        self.assertNotIn("deadbeef", text)
        self.assertNotIn("s3cret", text)


class MenuDPinTests(unittest.TestCase):
    """Menu D refuses a wheel that is not in the pin before unpacking anything."""

    def test_stray_wheel_refused(self) -> None:
        from core import vendor

        with tempfile.TemporaryDirectory() as tmp:
            wheels = os.path.join(tmp, "wheels")
            os.makedirs(wheels)
            with open(os.path.join(wheels, "evil-1.0-py3-none-any.whl"), "wb") as fh:
                fh.write(b"x")
            extracted = []
            with mock.patch.object(vendor, "VENDOR_WHEELS", wheels), \
                    mock.patch.object(vendor, "VENDOR_SITE", os.path.join(tmp, "site")), \
                    mock.patch.object(vendor, "_pinned_wheels", lambda: {}), \
                    mock.patch.object(vendor, "_extract_wheel", lambda *a: extracted.append(a)), \
                    mock.patch.object(vendor.subprocess, "run", lambda *a, **k: None), \
                    mock.patch("sys.stderr", io.StringIO()):
                with self.assertRaises(ValueError):
                    vendor.download_vendor_wheels()
            self.assertEqual(extracted, [])

    def test_downloads_each_supported_python(self) -> None:
        """One pip download per supported minor version; the floor keeps its micro version for Requires-Python."""
        from core import vendor

        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            wheels = os.path.join(tmp, "wheels")
            with mock.patch.object(vendor, "VENDOR_WHEELS", wheels), \
                    mock.patch.object(vendor, "VENDOR_SITE", os.path.join(tmp, "site")), \
                    mock.patch.object(vendor, "PYTHON_SUPPORTED_MIN", (3, 11, 5)), mock.patch("core.pycheck.range_problem", lambda *a: ""), \
                    mock.patch.object(vendor, "PYTHON_SUPPORTED_MAX", (3, 13)), \
                    mock.patch.object(vendor, "_pinned_wheels", lambda: {}), \
                    mock.patch.object(vendor, "ensure_vendor_site", lambda: None), \
                    mock.patch.object(vendor.subprocess, "run", lambda cmd, **k: calls.append(cmd)), \
                    mock.patch.object(vendor.sys, "version_info", (3, 12, 1)), \
                    mock.patch("sys.stderr", io.StringIO()):
                vendor.download_vendor_wheels()
        targets = [cmd[cmd.index("--python-version") + 1] for cmd in calls]
        self.assertEqual(targets, ["3.11.5", "3.12", "3.13"])
        self.assertTrue(all("--only-binary=:all:" in cmd and "--require-hashes" in cmd for cmd in calls))

    def test_running_python_outside_range_is_added(self) -> None:
        from core import vendor

        with mock.patch.object(vendor, "PYTHON_SUPPORTED_MIN", (3, 11, 5)), mock.patch("core.pycheck.range_problem", lambda *a: ""), \
                mock.patch.object(vendor, "PYTHON_SUPPORTED_MAX", (3, 12)), \
                mock.patch.object(vendor.sys, "version_info", (3, 16, 0)):
            self.assertEqual(vendor._target_pythons(), ["3.11.5", "3.12", "3.16"])

    def test_newer_abi3_build_is_shadowed(self) -> None:
        """cryptography cp311-abi3 and cp315-abi3 share _rust.pyd: only the oldest abi3 build is unpacked."""
        from core import vendor

        names = [
            "cryptography-50.0.2-cp311-abi3-win_amd64.whl",
            "cryptography-50.0.2-cp315-abi3.abi3t-win_amd64.whl",
            "cffi-2.1.1-cp311-cp311-win_amd64.whl",
            "cffi-2.1.1-cp315-cp315-win_amd64.whl",
            "bcrypt-5.0.0-cp39-abi3-win_amd64.whl",
            "requests-2.34.2-py3-none-any.whl",
            "cryptography-50.0.2-cp311-abi3-manylinux_2_28_x86_64.whl",
        ]
        self.assertEqual(vendor._shadowed_abi3_wheels(names),
                         {"cryptography-50.0.2-cp315-abi3.abi3t-win_amd64.whl"})

    def test_empty_site_skips_shadowed_wheel(self) -> None:
        """A first start that unpacks vendor/wheels skips the shadowed abi3 build too."""
        from core import vendor

        with tempfile.TemporaryDirectory() as tmp:
            wheels = os.path.join(tmp, "wheels")
            os.makedirs(wheels)
            for name in ("cryptography-50.0.2-cp315-abi3.abi3t-win_amd64.whl",
                         "cryptography-50.0.2-cp311-abi3-win_amd64.whl"):
                with open(os.path.join(wheels, name), "wb") as fh:
                    fh.write(b"x")
            digest = vendor._file_sha256(os.path.join(wheels, name))
            extracted = []
            with mock.patch.object(vendor, "VENDOR_WHEELS", wheels), \
                    mock.patch.object(vendor, "VENDOR_SITE", os.path.join(tmp, "site")), \
                    mock.patch.object(vendor, "_swap_staged_site", lambda: None), \
                    mock.patch.object(vendor, "_pinned_wheels", lambda: {("cryptography", "50.0.2"): {digest}}), \
                    mock.patch.object(vendor, "_extract_wheel", lambda path, dest: extracted.append(os.path.basename(path))), \
                    mock.patch.object(vendor.sys, "path", list(sys.path)):
                vendor.ensure_vendor_site()
        self.assertEqual(extracted, ["cryptography-50.0.2-cp311-abi3-win_amd64.whl"])


if __name__ == "__main__":
    unittest.main()
