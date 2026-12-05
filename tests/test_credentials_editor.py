"""Menu C (tools/credentials_editor.py): the parts that must not regress.

Backup naming and rotation, the keep / clear / double-entry rules for typed
values, keeping unknown keys, the admin_* -> api_* rename, hidden secrets in
the change list, the field checks, and the owner-only atomic write. Temporary
folders and scripted input only: no credentials.json, Controller or SSH host.
"""
import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "app"))

import config  # noqa: E402
from tools import credentials_editor as ce  # noqa: E402
from tools.credentials import ask as ask_mod  # noqa: E402
from core import credfile as doc_mod  # noqa: E402  (backup helpers live in core.credfile)
from tools.credentials import rules as rules_mod  # noqa: E402


class BackupTests(unittest.TestCase):
    """Backups are named by the old file's last change and only the newest N are kept."""

    def setUp(self) -> None:
        """A scratch folder per test."""
        self.dir = tempfile.mkdtemp()

    def tearDown(self) -> None:
        """Remove the scratch folder."""
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_name_uses_local_time_and_suffix_on_clash(self) -> None:
        """Same minute twice gets _2, then _3."""
        stamp = time.mktime((2026, 11, 30, 15, 40, 0, 0, 0, -1))
        first = doc_mod.backup_name(stamp, set())
        self.assertEqual(first, "credentials-2026-11-30_1540.json")
        self.assertEqual(doc_mod.backup_name(stamp, {first}), "credentials-2026-11-30_1540_2.json")
        self.assertEqual(
            doc_mod.backup_name(stamp, {first, "credentials-2026-11-30_1540_2.json"}),
            "credentials-2026-11-30_1540_3.json",
        )

    def test_rotation_keeps_newest_and_ignores_other_files(self) -> None:
        """Oldest backups go first; files that are not backups are never touched."""
        names = [f"credentials-2026-11-{d:02d}_1200.json" for d in range(1, 13)]
        names.append("credentials-2026-11-12_1200_2.json")
        for name in names + ["notes.txt"]:
            open(os.path.join(self.dir, name), "w").close()
        removed = doc_mod.rotate_backups(self.dir, 10)
        self.assertEqual(removed, names[:3])
        left = sorted(os.listdir(self.dir))
        self.assertIn("notes.txt", left)
        self.assertIn("credentials-2026-11-12_1200_2.json", left)
        self.assertEqual(len([n for n in left if n.startswith("credentials-")]), 10)

    def test_backup_copies_and_keeps_date(self) -> None:
        """The backup is a copy (the original stays) with the original's timestamp in its name and mtime."""
        src = os.path.join(self.dir, "credentials.json")
        with open(src, "w", encoding="utf-8") as fh:
            fh.write('{"a": "1"}')
        stamp = time.mktime((2026, 1, 2, 3, 4, 0, 0, 0, -1))
        os.utime(src, (stamp, stamp))
        dest = ce.backup_file(src, os.path.join(self.dir, "Old credentials"), 10)
        self.assertTrue(os.path.isfile(src))
        self.assertEqual(os.path.basename(dest), "credentials-2026-01-02_0304.json")
        self.assertAlmostEqual(os.path.getmtime(dest), stamp, delta=2)
        with open(dest, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), '{"a": "1"}')


class DocumentTests(unittest.TestCase):
    """Loading keeps what the editor does not know, renames old names, and refuses unreadable files."""

    def setUp(self) -> None:
        """A scratch folder per test."""
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "credentials.json")

    def tearDown(self) -> None:
        """Remove the scratch folder."""
        shutil.rmtree(self.dir, ignore_errors=True)

    def _write(self, obj) -> None:
        """Write obj as the credentials file."""
        with open(self.path, "w", encoding="utf-8") as fh:
            json.dump(obj, fh)

    def test_missing_file_is_blank(self) -> None:
        """No file: a blank document and no digest (so save makes no backup)."""
        doc, digest = ce.load_document(self.path)
        self.assertIsNone(digest)
        self.assertEqual(doc["collectives"], [])
        self.assertEqual(doc["ssh_password"], "")

    def test_unreadable_file_is_refused(self) -> None:
        """Bad JSON or a top-level list raises EditorError, so it is never overwritten."""
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        with self.assertRaises(ce.EditorError):
            ce.load_document(self.path)
        self._write([1, 2])
        with self.assertRaises(ce.EditorError):
            ce.load_document(self.path)

    def test_unknown_keys_survive(self) -> None:
        """mibs, ssh_host_keys and anything else unknown stay in the document."""
        self._write({"mibs": ["SNMP-MIB"], "custom": {"x": 1}, "collectives": [{"fqdn": "a.example", "ssh_host_keys": "k"}]})
        doc, _ = ce.load_document(self.path)
        self.assertEqual(doc["mibs"], ["SNMP-MIB"])
        self.assertEqual(doc["custom"], {"x": 1})
        self.assertEqual(doc["collectives"][0]["ssh_host_keys"], "k")

    def test_admin_names_renamed(self) -> None:
        """admin_* moves to api_* when api_* is empty, and is dropped when api_* is already set."""
        doc = {
            "admin_username": "old",
            "admin_password": "pw",
            "collectives": [{"fqdn": "a.example", "api_username": "keep", "admin_username": "drop"}],
        }
        done = ce.rename_legacy(doc)
        self.assertEqual(doc["api_username"], "old")
        self.assertEqual(doc["api_password"], "pw")
        self.assertNotIn("admin_username", doc)
        self.assertEqual(doc["collectives"][0]["api_username"], "keep")
        self.assertNotIn("admin_username", doc["collectives"][0])
        self.assertEqual(len(done), 3)


class ChangeListTests(unittest.TestCase):
    """The review list names every change and never a secret value."""

    def test_secret_values_never_shown(self) -> None:
        """A changed, set or cleared secret shows only that word."""
        before = {"api_password": "old-secret", "ssh_password": "", "snmp_auth": "gone-secret", "ntp_servers": []}
        after = {"api_password": "new-secret", "ssh_password": "fresh-secret", "snmp_auth": "",
                 "ntp_servers": [{"hostname": "192.0.2.1", "key": "abcd"}]}
        text = "\n".join(ce.describe_changes(before, after))
        for secret in ("old-secret", "new-secret", "fresh-secret", "gone-secret", "abcd"):
            self.assertNotIn(secret, text)
        self.assertIn("api_password: changed (hidden)", text)
        self.assertIn("ssh_password: set (hidden)", text)
        self.assertIn("snmp_auth: cleared (hidden)", text)
        self.assertIn("192.0.2.1: added (key set, no key type)", text)
        self.assertTrue(text.startswith("Global:"))

    def test_no_changes_is_empty(self) -> None:
        """An identical document gives no lines."""
        doc = {"a": "1", "collectives": [{"fqdn": "x.example"}]}
        self.assertEqual(ce.describe_changes(doc, json.loads(json.dumps(doc))), [])


class FieldCheckTests(unittest.TestCase):
    """The editor applies the same rules as the tools, under the current LAB_MODE."""

    def test_snmp_rules_follow_lab_mode(self) -> None:
        """15 characters outside LAB_MODE, 8 inside; spaces are refused either way."""
        with mock.patch.object(config, "LAB_MODE", False):
            self.assertIn("15", ce.field_error("auth", "short1234", {}, {}))
            self.assertEqual(ce.field_error("auth", "a" * 15, {}, {}), "")
            self.assertIn("STIG", ce.field_hint("auth"))
        with mock.patch.object(config, "LAB_MODE", True):
            self.assertEqual(ce.field_error("auth", "short123", {}, {}), "")
            self.assertIn("LAB_MODE", ce.field_hint("auth"))
        self.assertIn("spaces", ce.field_error("priv", "a" * 10 + " " + "b" * 10, {}, {}))

    def test_new_cz_password(self) -> None:
        """May equal the current SSH password; STIG rules unless LAB_MODE."""
        with mock.patch.object(config, "LAB_MODE", False):
            # Equal to the current password is allowed: menu 4 then only fixes boxes that reject it.
            self.assertEqual(ce.field_error("ssh_password_new", "Same-Pass-123456!", {}, {"ssh_password": "Same-Pass-123456!"}), "")
            self.assertIn("STIG", ce.field_error("ssh_password_new", "weak", {}, {}))
            self.assertEqual(ce.field_error("ssh_password_new", "Strong-Pass-12345!", {}, {}), "")
        with mock.patch.object(config, "LAB_MODE", True):
            self.assertEqual(ce.field_error("ssh_password_new", "weak", {}, {}), "")

    def test_names_hosts_and_controls(self) -> None:
        """SNMP user pattern, host check, no spaces in user names, no control characters anywhere."""
        self.assertNotEqual(ce.field_error("snmp_name", "bad user", {}, {}), "")
        self.assertEqual(ce.field_error("snmp_name", "AGAdmin", {}, {}), "")
        self.assertNotEqual(ce.field_error("fqdn", "not a host", {}, {}), "")
        self.assertEqual(ce.field_error("fqdn", "ctrl.example.com", {}, {}), "")
        self.assertNotEqual(ce.field_error("api_username", "a b", {}, {}), "")
        self.assertIn("control", ce.field_error("ssh_password", "x\ny", {}, {}))

    def test_allow_slots(self) -> None:
        """admin only on controller/logServer, https only on portal."""
        self.assertIn("admin", rules_mod.allow_slots("controller"))
        self.assertIn("https", rules_mod.allow_slots("portal"))
        self.assertNotIn("admin", rules_mod.allow_slots("gateway"))
        self.assertNotIn("https", rules_mod.allow_slots("all"))


class PromptTests(unittest.TestCase):
    """Enter keeps, 'clear' empties, secrets must match twice."""

    def test_secret_keep_clear_and_mismatch(self) -> None:
        """Blank keeps (""), clear is None, a mismatch asks again."""
        with mock.patch.object(ask_mod, "getpass", side_effect=[""]):
            self.assertEqual(ce.ask_secret("pw"), "")
        with mock.patch.object(ask_mod, "getpass", side_effect=["CLEAR"]):
            self.assertIsNone(ce.ask_secret("pw"))
        with mock.patch.object(ask_mod, "getpass", side_effect=["one", "two", "good", "good"]), \
                mock.patch("sys.stderr"):
            self.assertEqual(ce.ask_secret("pw"), "good")

    def test_collective_clear_inherits(self) -> None:
        """Clearing a collective field removes it (inherit global); clearing global leaves it empty."""
        editor = ce.CredentialsEditor.__new__(ce.CredentialsEditor)
        editor.doc = {"ssh_username": "cz"}
        col = {"ssh_username": "admin"}
        with mock.patch("builtins.input", side_effect=["clear"]), mock.patch("sys.stdout"):
            editor.edit_field(col, "ssh_username", "SSH username", False, collective=True)
        self.assertNotIn("ssh_username", col)
        glob = {"ssh_username": "cz"}
        with mock.patch("builtins.input", side_effect=["clear"]), mock.patch("sys.stdout"):
            editor.edit_field(glob, "ssh_username", "SSH username", False, collective=False)
        self.assertEqual(glob["ssh_username"], "")


class WriteTests(unittest.TestCase):
    """The new file is written whole and passes the tools' own permission check."""

    def test_write_is_private_and_complete(self) -> None:
        """write_document leaves a file require_private_file accepts, with the full document."""
        from core.fileperm import restrict_to_owner

        folder = tempfile.mkdtemp()
        # The folder check is part of the rule (others must not replace the
        # file), and a temp folder is shared, so make it owner-only first.
        restrict_to_owner(folder, directory=True)
        try:
            path = os.path.join(folder, "credentials.json")
            doc = {"api_username": "x", "collectives": [{"fqdn": "a.example"}]}
            ce.write_document(path, doc)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(json.load(fh), doc)
            from core.fileperm import require_private_file

            require_private_file(path)
            self.assertEqual([n for n in os.listdir(folder) if ".tmp-" in n], [])
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class RightsTests(unittest.TestCase):
    """Test login reports each admin right the tools need, from read-only GETs and the login reply."""

    def test_rights_from_probes_and_privileges(self) -> None:
        """200 = OK, 403 = missing, other = could not check; Edit comes from the listed privileges."""
        import api.appgate as appgate

        class _Reply:
            """Just the status code check_rights reads."""

            def __init__(self, code: int) -> None:
                self.status_code = code

        codes = iter((200, 403, 404))
        http = type("Http", (), {"get": staticmethod(lambda *a, **k: _Reply(next(codes)))})()
        client = appgate.AppGateClient("ctrl.example.com")
        client.login_privileges = [{"type": "View", "target": "All", "scope": {"all": True}}]
        with mock.patch.object(appgate, "_http", lambda: http), mock.patch.object(client, "_verify", lambda: True):
            got = {r["right"]: r["ok"] for r in client.check_rights()}
        self.assertEqual(got, {"View Appliance": True, "View Site": False,
                               "View Client Profile": None, "Edit Appliance": False,
                               "Check Status Appliance": True})  # not needed on v24
        client.login_privileges = None
        codes = iter((200, 200, 200))
        with mock.patch.object(appgate, "_http", lambda: http), mock.patch.object(client, "_verify", lambda: True):
            edit = [r for r in client.check_rights() if r["right"] == "Edit Appliance"][0]
        self.assertIsNone(edit["ok"])


class ReviewTreeTests(unittest.TestCase):
    """The review matches items by identity or name, not position, and reads as a tree."""

    def test_removing_first_collective(self) -> None:
        """Deleting collective 1 of 2 reads as that one removed; the other is untouched."""
        a = {"collectives": [{"fqdn": "a.example", "agip": "192.0.2.1"},
                             {"fqdn": "b.example", "agip": "192.0.2.2", "api_password": "x"}]}
        b = {"collectives": [{"fqdn": "b.example", "agip": "192.0.2.2", "api_password": "x"}]}
        self.assertEqual(ce.describe_changes(a, b), ["Collectives:", "  a.example: removed"])
        self.assertEqual(ce.describe_changes(a, b, [1]), ["Collectives:", "  a.example: removed"])

    def test_rename_by_identity(self) -> None:
        """With the editor's identity map, an FQDN edit is one change on that collective, not remove + add."""
        a = {"collectives": [{"fqdn": "a.example"}]}
        b = {"collectives": [{"fqdn": "x.example"}]}
        self.assertEqual(ce.describe_changes(a, b, [0]),
                         ["Collectives:", "  x.example:", "    fqdn: 'a.example' -> 'x.example'"])

    def test_ntp_and_allow_by_name(self) -> None:
        """Removing the first NTP server or allow row names only that one."""
        a = {"ntp_servers": ["192.0.2.1", "192.0.2.2"],
             "allowed_sources": {"all": {"ssh": [{"address": "192.0.2.0", "netmask": 24},
                                                 {"address": "198.51.100.0", "netmask": 24}]}}}
        b = {"ntp_servers": ["192.0.2.2"],
             "allowed_sources": {"all": {"ssh": [{"address": "198.51.100.0", "netmask": 24}]}}}
        self.assertEqual(ce.describe_changes(a, b), [
            "Global:", "  NTP servers:", "    192.0.2.1: removed",
            "  Allowed sources:", "    all > ssh: removed 192.0.2.0/24 on Any"])

    def test_change_count_ignores_headings(self) -> None:
        """Only real changes are counted for the unsaved-changes badge."""
        self.assertEqual(ce.change_count(["Global:", "  a: set (hidden)", "Collectives:", "  x: removed"]), 2)


class EditorLayoutTests(unittest.TestCase):
    """Old single-Controller files and Quit from a sub-page."""

    def test_single_controller_moved(self) -> None:
        """Top-level fqdn/agip become collective 1 and the review shows the move."""
        doc = {"fqdn": "ctrl.example.com", "agip": "192.0.2.10", "api_username": "x"}
        before = json.loads(json.dumps(doc))
        self.assertEqual(ce.move_single_controller(doc), ["top-level Controller ctrl.example.com -> collective 1"])
        self.assertEqual(doc["collectives"], [{"fqdn": "ctrl.example.com", "agip": "192.0.2.10"}])
        self.assertNotIn("fqdn", doc)
        text = " | ".join(ce.describe_changes(before, doc))
        self.assertIn("fqdn: removed (was 'ctrl.example.com')", text)
        self.assertIn("ctrl.example.com: added", text)
        self.assertEqual(ce.move_single_controller({"collectives": [{"fqdn": "a"}], "fqdn": "b"}), [])

    def test_quit_from_subpage(self) -> None:
        """Q on the Global page leaves menu C (no changes, so no question)."""
        ed = ce.CredentialsEditor.__new__(ce.CredentialsEditor)
        ed.doc = {"collectives": []}
        ed.original = {"collectives": []}
        ed._origin = {}
        ed.renamed = []
        with mock.patch("builtins.input", side_effect=["1", "q"]), mock.patch("sys.stdout", io.StringIO()):
            self.assertFalse(ed.run())

    def test_review_from_subpage(self) -> None:
        """V on a sub-page prints the review and stays on the page."""
        ed = ce.CredentialsEditor.__new__(ce.CredentialsEditor)
        ed.doc = {"ssh_username": "admin", "collectives": []}
        ed.original = {"ssh_username": "cz", "collectives": []}
        ed._origin = {}
        out = io.StringIO()
        with mock.patch("builtins.input", side_effect=["v", "b"]), mock.patch("sys.stdout", out):
            ed.fields_page(ed.doc, "Global defaults", collective=False)
        self.assertIn("ssh_username: 'cz' -> 'admin'", out.getvalue())


class IdentityReuseTests(unittest.TestCase):
    """A collective added after a delete is never mistaken for the deleted one."""

    def test_delete_then_add_is_not_a_rename(self) -> None:
        """Python may reuse a freed object's id(); the editor keeps the originals alive so it cannot."""
        folder = tempfile.mkdtemp()
        try:
            path = os.path.join(folder, "credentials.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"collectives": [{"fqdn": "a.example"}, {"fqdn": "b.example"}]}, fh)
            ed = ce.CredentialsEditor(path)
            ed.collectives().remove(ed.collectives()[0])
            for i in range(50):
                ed.collectives().append({"fqdn": f"n{i}.example"})
                ed.collectives().pop()
            ed.collectives().append({"fqdn": "c.example"})
            self.assertEqual(ed.changes(), ["Collectives:", "  c.example: added", "  a.example: removed"])
        finally:
            shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
