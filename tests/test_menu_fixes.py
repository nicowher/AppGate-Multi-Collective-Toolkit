"""Small menu fixes that must not regress: menu 4's per-collective save, the CA
import key check, the settings line color, and the credentials editor's
default user, same-value notice, auth/priv rule, non-text display and inherit
rule. Temporary files and scripted input only; no Controller or SSH host.
"""
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "app"))

import config  # noqa: E402
from core.inventory import STATUS_FAILED, STATUS_OK, Target  # noqa: E402
from tools import credentials_editor as ce  # noqa: E402


def _box(collective: int, aid: str, status: str) -> Target:
    """A minimal appliance in one collective with a run status."""
    t = Target(appliance_id=aid, hostname=aid, collective=collective)
    t.status = status
    return t


class CzPasswordSaveTests(unittest.TestCase):
    """A failed box in one collective must not stop the save for a collective whose boxes all changed."""

    def test_other_collective_failure_does_not_block(self) -> None:
        """Collective 2 fully changed -> recorded; collective 1 had a failed box -> left alone."""
        from tools import cz_password as cz

        folder = tempfile.mkdtemp()
        try:
            path = os.path.join(folder, "credentials.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"ssh_password": "old", "ssh_password_new": "NEW",
                           "collectives": [{"fqdn": "a.example"}, {"fqdn": "b.example"}]}, fh)
            cols = [{"index": "1", "fqdn": "a.example", "ssh_password_new": "NEW"},
                    {"index": "2", "fqdn": "b.example", "ssh_password_new": "NEW"}]
            boxes = [_box(1, "a1", STATUS_FAILED), _box(2, "b1", STATUS_OK), _box(2, "b2", STATUS_OK)]
            with mock.patch.object(cz, "CREDENTIALS_PATH", path), mock.patch("sys.stderr", io.StringIO()):
                cz._save_passwords({}, cols, boxes, boxes)
            with open(path, encoding="utf-8") as fh:
                saved = json.load(fh)
            self.assertEqual(saved["collectives"][1].get("ssh_password"), "NEW")
            self.assertNotIn("ssh_password", saved["collectives"][0])
            self.assertEqual(saved["ssh_password"], "old")
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class CaImportTests(unittest.TestCase):
    """A CA bundle that also holds a private key is refused before anything is written."""

    def test_private_key_refused(self) -> None:
        """PRIVATE KEY anywhere in the file stops the import."""
        from core.ca_pin import CaPinError, install_ca_file

        folder = tempfile.mkdtemp()
        try:
            src = os.path.join(folder, "bundle.pem")
            with open(src, "w", encoding="utf-8") as fh:
                fh.write("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
                         "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\n")
            with self.assertRaises(CaPinError) as ctx:
                install_ca_file("ctrl.example.com", src)
            self.assertIn("private key", str(ctx.exception))
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class SettingsLineTests(unittest.TestCase):
    """The whole settings line is colored when the value is not the production setting."""

    def test_whole_line(self) -> None:
        """LAB_MODE True: the line starts with the color code; LAB_MODE False: plain."""
        from core import color
        from tools import settings

        with mock.patch.object(color, "enabled", lambda stream=None: True):
            on = settings._setting_line(2, "LAB_MODE", True, "hint")
            off = settings._setting_line(2, "LAB_MODE", False, "hint")
            strict_off = settings._setting_line(4, "CNSA_STRICT", False, "hint")
        self.assertTrue(on.startswith(color.YELLOW) and "LAB_MODE = True  (hint)" in on)
        self.assertEqual(off, "   2) LAB_MODE = False  (hint)")
        self.assertTrue(strict_off.startswith(color.YELLOW))


class EditorFieldTests(unittest.TestCase):
    """Default user, same-value notice, auth/priv rule, non-text display, inherit rule."""

    def _editor(self, doc: dict) -> ce.CredentialsEditor:
        """An editor on an in-memory document (no file)."""
        ed = ce.CredentialsEditor.__new__(ce.CredentialsEditor)
        ed.doc = doc
        return ed

    def test_empty_global_ssh_user_defaults_to_cz(self) -> None:
        """Enter on an empty Global SSH username sets cz; a collective still inherits."""
        ed = self._editor({"ssh_username": ""})
        with mock.patch("builtins.input", side_effect=[""]), mock.patch("sys.stdout", io.StringIO()):
            ed.edit_field(ed.doc, "ssh_username", "SSH username", False, collective=False)
        self.assertEqual(ed.doc["ssh_username"], "cz")
        col = {}
        with mock.patch("builtins.input", side_effect=[""]), mock.patch("sys.stdout", io.StringIO()):
            ed.edit_field(col, "ssh_username", "SSH username", False, collective=True)
        self.assertNotIn("ssh_username", col)

    def test_same_value_says_so(self) -> None:
        """Re-typing the stored secret prints a notice and changes nothing."""
        ed = self._editor({"snmp_priv": "SamePrivPass12345"})
        out = io.StringIO()
        with mock.patch.object(ce, "getpass", side_effect=["SamePrivPass12345"] * 2), mock.patch("sys.stdout", out):
            ed.edit_field(ed.doc, "snmp_priv", "SNMP priv", True, collective=False)
        self.assertIn("same as the current value", out.getvalue())
        self.assertEqual(ed.doc["snmp_priv"], "SamePrivPass12345")

    def test_identical_auth_priv(self) -> None:
        """Refused with LAB_MODE off, allowed (warning only) with it on."""
        doc = {"snmp_auth": "SharedPassword123"}
        with mock.patch.object(config, "LAB_MODE", False):
            self.assertIn("differ", ce.field_error("snmp_priv", "SharedPassword123", doc, doc))
            self.assertEqual(ce.field_error("snmp_priv", "OtherPassword1234", doc, doc), "")
        with mock.patch.object(config, "LAB_MODE", True):
            self.assertEqual(ce.field_error("snmp_priv", "SharedPassword123", doc, doc), "")

    def test_non_text_shown(self) -> None:
        """A true/false or number value is named, not shown as empty; a non-text admin_* is reported."""
        shown = ce.CredentialsEditor._display({"ssh_password": True}, "ssh_password", True, colored=False)
        self.assertIn("not text", shown)
        doc = {"admin_password": 5}
        self.assertIn("global: admin_password dropped (not text)", ce.rename_legacy(doc))
        self.assertNotIn("api_password", doc)

    def test_effective_uses_loader_rule(self) -> None:
        """Collective value wins, else global, whitespace-only counts as unset."""
        ed = self._editor({"ssh_username": "cz", "api_username": "AGAPI", "ntp_servers": []})
        eff = ed.effective(1, {"fqdn": "a.example", "api_username": "  ", "ssh_username": "admin"})
        self.assertEqual(eff["ssh_username"], "admin")
        self.assertEqual(eff["api_username"], "AGAPI")

    def test_noncompliant_password_warns_not_refuses(self) -> None:
        """A weak current SSH password is kept, with a STIG warning (LAB_MODE off)."""
        ed = self._editor({"ssh_password": "old"})
        err = io.StringIO()
        with mock.patch.object(config, "LAB_MODE", False), \
                mock.patch.object(ce, "getpass", side_effect=["weak", "weak"]), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err):
            ed.edit_field(ed.doc, "ssh_password", "SSH password", True, collective=False)
        self.assertEqual(ed.doc["ssh_password"], "weak")
        self.assertIn("STIG", err.getvalue())


class LoginAndRightsTests(unittest.TestCase):
    """Rights probes use the tools' page shape; a certificate-name failure is named as such."""

    def test_rights_probe_uses_page_range(self) -> None:
        """Each View probe asks for the same 0-49 page _paged_get uses (0-0 got HTTP 422 live)."""
        import api.appgate as appgate

        seen = []

        class _Reply:
            """Status only."""
            status_code = 200
            text = ""

        def _get(url, **kwargs):
            """Record the range sent."""
            seen.append(kwargs.get("params"))
            return _Reply()

        http = type("Http", (), {"get": staticmethod(_get)})()
        client = appgate.AppGateClient("ctrl.example.com")
        client.login_privileges = []
        with mock.patch.object(appgate, "_http", lambda: http), mock.patch.object(client, "_verify", lambda: True):
            client.check_rights()
        self.assertEqual(seen, [{"range": f"0-{config.APPLIANCE_LIST_PAGE - 1}"}] * 3)

    def test_cert_name_mismatch(self) -> None:
        """The urllib3 hostname-mismatch text is recognised; an untrusted CA is not."""
        from api.appgate import _cert_name_mismatch

        self.assertTrue(_cert_name_mismatch(Exception(
            "certificate verify failed: Hostname mismatch, certificate is not valid for 'ctrl.example.com'.")))
        self.assertFalse(_cert_name_mismatch(Exception("certificate verify failed: unable to get local issuer certificate")))


class FormCancelTests(unittest.TestCase):
    """Enter on an empty required field cancels a form instead of looping."""

    def _editor(self, doc: dict) -> ce.CredentialsEditor:
        """An editor on an in-memory document (no file)."""
        ed = ce.CredentialsEditor.__new__(ce.CredentialsEditor)
        ed.doc = doc
        return ed

    def test_ntp_allow_and_collective_cancel(self) -> None:
        """NTP server, allowed-sources row and Add collective all stop on a blank first answer."""
        ed = self._editor({"collectives": []})
        with mock.patch("builtins.input", side_effect=[""]), mock.patch("sys.stdout", io.StringIO()):
            self.assertIsNone(ed._ntp_form({}))
        with mock.patch("builtins.input", side_effect=[""]), mock.patch("sys.stdout", io.StringIO()):
            self.assertIsNone(ce.CredentialsEditor._allow_form({}))
        with mock.patch("builtins.input", side_effect=[""]), mock.patch("sys.stdout", io.StringIO()):
            ed.add_collective()
        self.assertEqual(ed.doc["collectives"], [])

    def test_nonstandard_slot_listed(self) -> None:
        """A slot with rows that the type does not normally have is shown and marked."""
        ed = self._editor({})
        src = {"all": {"ssh": [], "admin": [{"address": "192.0.2.0", "netmask": 24}], "bogus": [{"x": 1}]}}
        out = io.StringIO()
        with mock.patch("builtins.input", side_effect=["b"]), mock.patch("sys.stdout", out):
            ed.allow_slots_page(src, "all", "Global")
        text = out.getvalue()
        self.assertIn("admin", text)
        self.assertIn("not a standard slot for this type", text)
        self.assertIn("unknown slot; menu 6 ignores it", text)


class FirstRunTests(unittest.TestCase):
    """The first-run screen offers setup or a skip to the main menu."""

    def test_skip_and_setup(self) -> None:
        """2 skips without opening the editor; Enter opens it."""
        import main

        calls = []
        real_isfile = os.path.isfile
        with mock.patch.object(main.os.path, "isfile",
                               lambda p: False if p.endswith("credentials.json") else real_isfile(p)),                 mock.patch.object(main, "_run_selected_tool", lambda c, r: (calls.append(c), -1)[1]),                 mock.patch("sys.stdout", io.StringIO()):
            with mock.patch("builtins.input", side_effect=["2"]):
                self.assertFalse(main._startup_setup())
            self.assertEqual(calls, [])
            with mock.patch("builtins.input", side_effect=[""]):
                self.assertFalse(main._startup_setup())
            self.assertEqual(calls, ["c"])


if __name__ == "__main__":
    unittest.main()
