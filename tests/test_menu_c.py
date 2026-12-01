"""Menu C (credentials editor): field rules, forms, review, CA import, save, effective values.

Temporary files and scripted input only; no Controller or SSH host.
"""
import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "app"))

import config  # noqa: E402
from tools import credentials_editor as ce  # noqa: E402
from tools.credentials import ask as ask_mod  # noqa: E402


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
        with mock.patch.object(ask_mod, "getpass", side_effect=["SamePrivPass12345"] * 2), mock.patch("sys.stdout", out):
            ed.edit_field(ed.doc, "snmp_priv", "SNMP priv", True, collective=False)
        self.assertIn("same as the current value", out.getvalue())
        self.assertEqual(ed.doc["snmp_priv"], "SamePrivPass12345")

    def test_identical_auth_priv(self) -> None:
        """Refused with LAB_MODE off, allowed (warning only) with it on."""
        user = {"auth": "SharedPassword123"}
        with mock.patch.object(config, "LAB_MODE", False):
            self.assertIn("differ", ce.field_error("priv", "SharedPassword123", user, {}))
            self.assertEqual(ce.field_error("priv", "OtherPassword1234", user, {}), "")
        with mock.patch.object(config, "LAB_MODE", True):
            self.assertEqual(ce.field_error("priv", "SharedPassword123", user, {}), "")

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
                mock.patch.object(ask_mod, "getpass", side_effect=["weak", "weak"]), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err):
            ed.edit_field(ed.doc, "ssh_password", "SSH password", True, collective=False)
        self.assertEqual(ed.doc["ssh_password"], "weak")
        self.assertIn("STIG", err.getvalue())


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


class ReviewNonListSlotTests(unittest.TestCase):
    """A malformed allowed-sources slot is reported, not a crash."""

    def test_true_slot(self) -> None:
        """"ssh": true gives one line and no exception."""
        lines = ce.describe_changes({}, {"allowed_sources": {"all": {"ssh": True}}})
        self.assertIn("    all > ssh: not a list (bool); edit or delete it", lines)


class FormAndCancelTests(unittest.TestCase):
    """Allowed-sources fields are checked as typed; Q cancels both exclude prompts."""

    def _form(self, answers):
        """Run the allowed-sources add form with scripted answers; returns (row, stderr text)."""
        feed = iter(answers)
        err = io.StringIO()
        with mock.patch("builtins.input", lambda *_: next(feed)), mock.patch("sys.stdout", io.StringIO()), \
                mock.patch("sys.stderr", err):
            row = ce.CredentialsEditor._allow_form({})
        return row, err.getvalue()

    def test_bad_address_refused_at_address(self) -> None:
        """A control character or a name is refused at Address, before Netmask is asked."""
        row, err = self._form(["\x06", "not-an-ip", "192.0.2.0", "24", ""])
        self.assertEqual(row, {"address": "192.0.2.0", "netmask": 24})
        self.assertEqual(err.count("Not an IP address"), 2)
        self.assertNotIn("netmask", err.lower())

    def test_bad_netmask_refused_at_netmask(self) -> None:
        """A bad netmask is asked again on its own; /0 only on the any-address rows."""
        row, err = self._form(["192.0.2.0", "\x06", "0", "33", "24", ""])
        self.assertEqual(row, {"address": "192.0.2.0", "netmask": 24})
        self.assertEqual(err.count("Try again (Enter on an empty netmask cancels)"), 3)
        row, _err = self._form(["::", "0", ""])
        self.assertEqual(row, {"address": "::", "netmask": 0})


class EditorFlowTests(unittest.TestCase):
    """Save from a sub-page, Ctrl+C in a form, and what the tools will use."""

    def test_save_from_subpage(self) -> None:
        """S on the Global page saves (after the confirm) and ends menu C."""
        ed = ce.CredentialsEditor.__new__(ce.CredentialsEditor)
        ed.doc = {"ssh_username": "admin", "collectives": []}
        ed.original = {"ssh_username": "cz", "collectives": []}
        ed._origin = {}
        ed.renamed = []
        with mock.patch.object(ed, "save", lambda: True),                 mock.patch("builtins.input", side_effect=["1", "s"]), mock.patch("sys.stdout", io.StringIO()):
            self.assertTrue(ed.run())

    def test_form_cancel(self) -> None:
        """Ctrl+C in a form cancels only the form; a confirmed stop still unwinds; empty netmask cancels."""
        from core.utils import OperatorStop

        def interrupted(_start):
            raise KeyboardInterrupt

        def stopped(_start):
            raise OperatorStop

        with mock.patch("sys.stdout", io.StringIO()) as out:
            self.assertIsNone(ask_mod._cancellable(interrupted, {}))
            self.assertIsNone(ask_mod._cancellable(interrupted, {"address": "192.0.2.1"}))
        self.assertIn("Not added.", out.getvalue())
        self.assertIn("Not changed.", out.getvalue())
        with self.assertRaises(OperatorStop):
            ask_mod._cancellable(stopped, {})
        feed = iter(["192.0.2.7", ""])
        with mock.patch("builtins.input", lambda *_: next(feed)), mock.patch("sys.stdout", io.StringIO()):
            self.assertIsNone(ce.CredentialsEditor._allow_form({}))

    def test_effective_view_marks_source(self) -> None:
        """Own values say own, inherited ones global; secrets only set."""
        doc = {"api_username": "AGAPI", "api_password": "Secret-Value-1", "ntp_servers": ["ntp.example.com"],
               "collectives": [{"fqdn": "ctrl.example.com", "snmp_system": {"sysLocation": "DC1"}}]}
        with mock.patch.object(ce, "load_document", lambda path: (doc, None)):
            ed = ce.CredentialsEditor("unused.json")
        out = io.StringIO()
        with mock.patch("builtins.input", lambda *_: ""), mock.patch("sys.stdout", out):
            ed.show_effective(1, doc["collectives"][0])
        text = out.getvalue()
        self.assertIn("AGAPI", text)
        self.assertNotIn("Secret-Value-1", text)
        self.assertIn("ntp.example.com", text)
        self.assertIn("sysLocation DC1", text)
        self.assertIn("own", text)
        self.assertIn("global", text)


if __name__ == "__main__":
    unittest.main()
