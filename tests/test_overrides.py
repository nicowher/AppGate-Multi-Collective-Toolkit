"""The "global" entry in a collective's list: global plus own, the own entry winning on a match.

Pure functions and menu C on an in-memory document; no Controller, no box.
Passphrases here are test values.
"""
import io
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "app"))

from core import overrides as ov  # noqa: E402
from core import snmp_model as sm  # noqa: E402
from core.ntp_model import resolve_ntp_servers  # noqa: E402
from core.prompts import resolve_allowed_sources  # noqa: E402
from tools import credentials_editor as ce  # noqa: E402
from tools.credentials.review import describe_changes  # noqa: E402

A = "AuthPassphrase-0001"
P = "PrivPassphrase-0002"


def _user(name, **extra):
    """A valid read-only authPriv user."""
    row = {"name": name, "auth": A, "priv": P}
    row.update(extra)
    return row


def _row(addr, mask=24):
    """One allowed-sources row."""
    return {"address": addr, "netmask": mask}


class MarkerTests(unittest.TestCase):
    """The helpers every tool and menu C share."""

    def test_marker_any_case_only_text(self) -> None:
        self.assertTrue(ov.is_marker(" Global "))
        self.assertFalse(ov.is_marker({"hostname": "global"}))
        self.assertEqual(ov.split_global(["global", "x", "GLOBAL"]), (True, ["x"]))
        self.assertEqual(ov.split_global("global"), (False, []))

    def test_merge_own_wins_in_place(self) -> None:
        out = ov.merge_by_key(["a", "b"], ["B", "c"], str.lower)
        self.assertEqual(out, ["a", "B", "c"])

    def test_merge_keeps_every_own_row_for_a_key(self) -> None:
        """Two own rows for one global key both stay, as without "global"."""
        out = ov.merge_by_key(["a", "b"], ["A1", "A2", "c"], lambda r: r[0].lower())
        self.assertEqual(out, ["A1", "A2", "b", "c"])


class ResolverTests(unittest.TestCase):
    """What menus 1, 2, 5 and 6 get for a collective."""

    def test_snmp_users_global_plus_own(self) -> None:
        creds = {"snmp_users": [_user("A"), _user("B")]}
        col = {"snmp_users": ["global", _user("B", oids=["1.3.6.1.2.1.1"]), _user("C2only")]}
        users = sm.resolve_snmp(col, creds, lab=False).users
        self.assertEqual([u.name for u in users], ["A", "B", "C2only"])
        self.assertEqual(users[1].oids, ["1.3.6.1.2.1.1"])

    def test_snmp_without_marker_replaces(self) -> None:
        creds = {"snmp_users": [_user("A")]}
        users = sm.resolve_snmp({"snmp_users": [_user("C2only")]}, creds, lab=False).users
        self.assertEqual([u.name for u in users], ["C2only"])

    def test_snmp_marker_alone_is_global(self) -> None:
        creds = {"snmp_users": [_user("A")], "snmp_extra_lines": ["sysServices 72"]}
        cfg = sm.resolve_snmp({"snmp_users": ["global"], "snmp_extra_lines": ["global", "sysServices 72"]}, creds, lab=False)
        self.assertEqual([u.name for u in cfg.users], ["A"])
        self.assertEqual(cfg.extra, ["sysServices 72"])

    def test_broken_global_snmp_list_still_stops(self) -> None:
        """A global value that is not a list is an error even when the collective uses "global"."""
        with self.assertRaises(ValueError):
            sm.resolve_snmp({"snmp_users": ["global", _user("C2only")]}, {"snmp_users": "bad"}, lab=False)

    def test_resolver_and_menu_c_use_one_key(self) -> None:
        """An extra line that differs only by spaces replaces the global one, in the run and in menu C's view."""
        creds = {"snmp_extra_lines": ["sysServices 72"], "snmp_users": [_user("A")]}
        col = {"fqdn": "ctrl.example.com", "snmp_extra_lines": ["global", "  sysServices 72  "]}
        self.assertEqual(sm.resolve_snmp(col, creds, lab=False).extra, ["sysServices 72"])
        with mock.patch.object(ce, "load_document", lambda path: (dict(creds, collectives=[col]), None)):
            ed = ce.CredentialsEditor("unused.json")
        rows, where = ed._merged_list(col, "snmp_extra_lines")
        self.assertEqual([(r.strip(), tag) for r, tag in rows], [("sysServices 72", "own")])
        self.assertIs(ov.ROW_KEYS["ntp_servers"], ov.ntp_key)

    def test_ntp_global_plus_own(self) -> None:
        creds = {"ntp_servers": ["ntp1.example.com", "ntp2.example.com"]}
        col = {"ntp_servers": ["global", "NTP2.example.com", "ntp3.example.com"]}
        hosts = [r["hostname"] for r in resolve_ntp_servers(col, creds)]
        self.assertEqual(hosts, ["ntp1.example.com", "NTP2.example.com", "ntp3.example.com"])

    def test_allowed_overlay(self) -> None:
        creds = {"allowed_sources": {"all": {"ssh": [_row("192.0.2.0")], "spa": [_row("192.0.2.64", 26)]}}}
        col = {"allowed_sources": {"all": {"ssh": ["global", _row("198.51.100.0")], "spa": []}}}
        out = resolve_allowed_sources(col, creds)
        self.assertEqual(out["all"]["ssh"], [_row("192.0.2.0"), _row("198.51.100.0")])
        # An empty slot keeps the global rows once the map is in overlay mode.
        self.assertEqual(out["all"]["spa"], [_row("192.0.2.64", 26)])
        self.assertFalse(any(ov.is_marker(r) for rows in out["all"].values() for r in rows))

    def test_allowed_without_marker_replaces(self) -> None:
        creds = {"allowed_sources": {"all": {"ssh": [_row("192.0.2.0")]}}}
        col = {"allowed_sources": {"all": {"spa": [_row("198.51.100.0")]}}}
        self.assertEqual(resolve_allowed_sources(col, creds), col["allowed_sources"])


class TopLevelMarkerTests(unittest.TestCase):
    """"global" in a top-level list makes the file invalid for every tool (E21)."""

    def test_places_found(self) -> None:
        doc = {"snmp_users": ["global"], "ntp_servers": ["ntp1.example.com"],
               "allowed_sources": {"all": {"ssh": ["global"], "spa": []}},
               "collectives": [{"snmp_users": ["global"]}]}
        self.assertEqual(ov.top_level_markers(doc), ["snmp_users", "allowed_sources all > ssh"])

    def test_loader_stops_with_e21(self) -> None:
        import json
        import tempfile

        from core import utils
        from core.utils import HaltError

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "credentials.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"ntp_servers": ["global", "ntp1.example.com"]}, fh)
            err = io.StringIO()
            with mock.patch.object(utils, "_require_private_credentials", lambda _p: None), \
                    mock.patch("sys.stderr", err), mock.patch("sys.stdout", io.StringIO()):
                with self.assertRaises(HaltError):
                    utils.load_credentials(path)
            self.assertIn('"global" is in the top-level ntp_servers', err.getvalue())


class EditorTests(unittest.TestCase):
    """Menu C: G toggles, the entry is never a numbered row, review and effective view."""

    def _editor(self, doc):
        with mock.patch.object(ce, "load_document", lambda path: (doc, None)):
            return ce.CredentialsEditor("unused.json")

    def _run(self, fn, answers):
        it = iter(answers)
        out = io.StringIO()
        with mock.patch("builtins.input", lambda *_: next(it)), mock.patch("sys.stdout", out):
            fn()
        return out.getvalue()

    def test_g_toggles_and_rows_skip_marker(self) -> None:
        col = {"fqdn": "ctrl.example.com", "snmp_users": [_user("C2only")]}
        doc = {"snmp_users": [_user("A")], "collectives": [col]}
        ed = self._editor(doc)
        text = self._run(lambda: ed.snmp_users_page(col, "Collective 1", collective=True), ["global", "b"])
        self.assertEqual(col["snmp_users"][0], "global")
        self.assertIn("Global entries: included.", text)
        # Delete row 1: the own user, not the "global" entry.
        self._run(lambda: ed.snmp_users_page(col, "Collective 1", collective=True), ["d", "1", "y", "b"])
        self.assertEqual(col["snmp_users"], ["global"])
        self.assertEqual(ed._snmp_count(col["snmp_users"]), 0)

    def test_g_refuses_non_list_value(self) -> None:
        col = {"fqdn": "ctrl.example.com", "snmp_users": "hand-edited"}
        ed = self._editor({"collectives": [col]})
        err = io.StringIO()
        with mock.patch.object(ed, "_own_rows", lambda holder, key: ([], 0)), mock.patch("sys.stderr", err),                 mock.patch("sys.stdout", io.StringIO()):
            ed._toggle_global(col, "snmp_users")
        self.assertEqual(col["snmp_users"], "hand-edited")
        self.assertIn("not a list", err.getvalue())

    def test_global_page_lists_marker_as_row_to_delete(self) -> None:
        doc = {"snmp_users": ["global", _user("A")]}
        ed = self._editor(doc)
        text = self._run(lambda: ed.snmp_users_page(doc, "Global"), ["d", "1", "y", "b"])
        self.assertIn("only for a collective's list; delete it", text)
        self.assertEqual([u["name"] for u in doc["snmp_users"]], ["A"])

    def test_global_page_has_no_toggle(self) -> None:
        doc = {"ntp_servers": []}
        ed = self._editor(doc)
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            self._run(lambda: ed.ntp_page(doc, "Global"), ["g", "b"])
        self.assertEqual(doc["ntp_servers"], [])
        self.assertIn("Choose one of", err.getvalue())

    def test_allow_slot_toggle_creates_slot(self) -> None:
        col = {"fqdn": "ctrl.example.com"}
        doc = {"collectives": [col]}
        ed = self._editor(doc)
        src = {}
        self._run(lambda: ed.allow_rows_page(src, "all", "ssh", "Collective 1", collective=True), ["g", "b"])
        self.assertEqual(src, {"all": {"ssh": ["global"]}})

    def test_review_reports_marker_not_row(self) -> None:
        before = {"collectives": [{"fqdn": "c.example.com", "ntp_servers": ["ntp3.example.com"]}]}
        after = {"collectives": [{"fqdn": "c.example.com", "ntp_servers": ["global", "ntp3.example.com"]}]}
        text = "\n".join(describe_changes(before, after))
        self.assertIn("global entries: included", text)
        self.assertNotIn("global: added", text)

    def test_review_names_top_level_marker_invalid(self) -> None:
        """On Global the entry was never "included"; the review calls it invalid."""
        before = {"snmp_extra_lines": ["global", "sysServices 72"]}
        after = {"snmp_extra_lines": ["sysServices 72"]}
        text = "\n".join(describe_changes(before, after))
        self.assertIn('removed the invalid "global" entry', text)
        self.assertNotIn("no longer included", text)

    def test_global_page_delete_prompt_names_marker(self) -> None:
        doc = {"snmp_extra_lines": ["global", "sysServices 72"]}
        ed = self._editor(doc)
        prompts = []
        it = iter(["d", "1", "y", "b"])

        def fake_input(prompt=""):
            prompts.append(prompt)
            return next(it)

        with mock.patch("builtins.input", fake_input), mock.patch("sys.stdout", io.StringIO()):
            ed.snmp_extra_page(doc, "Global")
        self.assertTrue(any("only for a collective's list" in p for p in prompts if "Delete" in p))
        self.assertEqual(doc["snmp_extra_lines"], ["sysServices 72"])

    def test_global_counts_mark_invalid_entry(self) -> None:
        """Global page counts include the "global" entry and name it; a collective's type line says global +."""
        self.assertEqual(ov.marker_count({"all": {"ssh": ["global", _row("192.0.2.0")], "spa": ["Global"]}}), 2)
        self.assertEqual(ce.CredentialsEditor._list_note(True, 1, "line(s)", False, 1), '2 line(s), 1 invalid ("global")')
        self.assertEqual(ce.CredentialsEditor._list_note(False, 0, "line(s)", False, 0), "none")
        block = {"ssh": ["global", _row("192.0.2.0")]}
        self.assertEqual(ce.CredentialsEditor._type_note(block, 1, True), "global + 1 row(s)")
        self.assertEqual(ce.CredentialsEditor._type_note(block, 1, False), '2 row(s), 1 invalid ("global")')
        self.assertEqual(ce.CredentialsEditor._type_note({"ssh": [_row("192.0.2.0")]}, 1, True), "1 row(s)")

    def test_effective_view_tags_rows(self) -> None:
        col = {"fqdn": "ctrl.example.com", "snmp_users": ["global", _user("C2only")]}
        doc = {"snmp_users": [_user("A")], "collectives": [col]}
        ed = self._editor(doc)
        text = self._run(lambda: ed.show_effective(1, col), [""])
        self.assertIn("2 user(s)", text)
        self.assertIn("global + own", text)
        self.assertNotIn(A, text)

    def test_test_login_ntp_is_merged(self) -> None:
        col = {"fqdn": "ctrl.example.com", "ntp_servers": ["global", "ntp3.example.com"]}
        doc = {"ntp_servers": ["ntp1.example.com"], "collectives": [col]}
        ed = self._editor(doc)
        self.assertEqual(ed.effective(1, col)["ntp_servers"], ["ntp1.example.com", "ntp3.example.com"])


if __name__ == "__main__":
    unittest.main()
