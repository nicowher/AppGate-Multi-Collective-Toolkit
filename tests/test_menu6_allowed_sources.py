"""Menu 6 (allowed sources): open-slot narrowing, lockout check, prefix 0, the real change per slot.

Temporary files and scripted input only; no Controller or SSH host.
"""
import io
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "app"))

from core.inventory import Target  # noqa: E402



def _box(collective: int, aid: str, status: str) -> Target:
    """A minimal appliance in one collective with a run status."""
    t = Target(appliance_id=aid, hostname=aid, collective=collective)
    t.status = status
    return t


class AllowNarrowingTests(unittest.TestCase):
    """Menu 6 Add onto a slot that is open to any address (empty) is treated like a Replace."""

    ROW = {"address": "192.0.2.10", "netmask": 32}

    def _appliance(self, ssh_rows, admin_rows=None):
        """An appliance GET with an SSH slot and, optionally, an Admin slot."""
        doc = {"id": "a1", "name": "box", "sshServer": {"allowSources": list(ssh_rows)}}
        if admin_rows is not None:
            doc["adminInterface"] = {"allowSources": list(admin_rows)}
        return doc

    def _client(self, doc):
        """A client whose GET returns doc and whose PUT is recorded, not sent."""
        import api.appgate as appgate

        client = appgate.AppGateClient("ctrl.example.com", api_version="24")
        sent = []
        client._get_appliance = lambda _id: json.loads(json.dumps(doc))
        client.note_rollback = lambda *a, **k: None
        client._sanitize_appliance_for_put = lambda body: body
        client._assert_put_safe = lambda *a, **k: None
        client._put_appliance_body = lambda body, what="": sent.append(body)
        return client, sent

    def _preview(self, client, desired):
        """Run the menu 6 preview for one box with a fixed plan; returns (box, narrowing, stdout)."""
        from tools import allowed_sources as al

        box = _box(1, "a1", "pending")
        out = io.StringIO()
        narrowing = {}
        with mock.patch.object(al, "_plan_all", lambda sel, cols: {al._plan_key(box): desired}), \
                mock.patch("sys.stdout", out), mock.patch("sys.stderr", io.StringIO()):
            al._preview([box], {1: client}, [], {}, overwrite=False, narrowing=narrowing)
        return box, narrowing, out.getvalue()

    def test_empty_slot_is_narrowing(self) -> None:
        """An empty SSH slot is recorded and the preview says it is open to any address now."""
        client, _ = self._client(self._appliance([]))
        box, narrowing, text = self._preview(client, {"sshServer": [self.ROW]})
        self.assertEqual(narrowing, {"1:a1": ["sshServer"]})
        self.assertIn("open to ANY address now", text)
        self.assertEqual(box.status, "preview")

    def test_slot_with_rows_is_not_narrowing(self) -> None:
        """Add onto a slot that already has rows only gains rows: no narrowing."""
        client, _ = self._client(self._appliance([{"address": "192.0.2.20", "netmask": 32}]))
        _box_, narrowing, text = self._preview(client, {"sshServer": [self.ROW]})
        self.assertEqual(narrowing, {})
        self.assertNotIn("open to ANY", text)

    def test_unreadable_slots_fail_closed(self) -> None:
        """When the slots cannot be read, every planned slot counts as narrowing."""
        client, _ = self._client(self._appliance([]))

        def boom(_id):
            raise RuntimeError("GET failed")

        client._get_appliance = boom
        _box_, narrowing, _text = self._preview(client, {"sshServer": [self.ROW], "adminInterface": [self.ROW]})
        self.assertEqual(sorted(narrowing["1:a1"]), ["adminInterface", "sshServer"])

    def test_already_set_is_per_slot(self) -> None:
        """A row present in SSH does not make the Admin slot already set; present in both is."""
        client, _ = self._client(self._appliance([self.ROW], admin_rows=[{"address": "192.0.2.99", "netmask": 32}]))
        box, _n, _t = self._preview(client, {"sshServer": [self.ROW], "adminInterface": [self.ROW]})
        self.assertEqual(box.status, "preview")
        client, _ = self._client(self._appliance([self.ROW], admin_rows=[self.ROW]))
        box, _n, _t = self._preview(client, {"sshServer": [self.ROW], "adminInterface": [self.ROW]})
        self.assertEqual(box.status, "unchanged")

    def test_lockout_check_and_yes_for_narrowing(self) -> None:
        """Narrowing halts E20 when this computer is not listed; otherwise it needs y then YES."""
        from core.utils import HaltError
        from tools import allowed_sources as al

        box = _box(1, "a1", "preview")
        narrow = {al._plan_key(box): {"sshServer": [self.ROW]}}
        with mock.patch.object(al, "_outbound_ip", lambda peer: "192.0.2.50"), \
                mock.patch.object(al, "_lockout_peers", lambda t: ["box.example"]), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(HaltError):
                al._check_lockout([box], narrow, mode="add")
        with mock.patch.object(al, "_outbound_ip", lambda peer: "192.0.2.10"), \
                mock.patch.object(al, "_lockout_peers", lambda t: ["box.example"]), \
                mock.patch("sys.stderr", io.StringIO()):
            al._check_lockout([box], narrow, mode="add")
        for answers, expected in ((["y", "YES"], True), (["y", "yes", "YES"], True), (["y", "yes", "n"], False),
                                 (["y", ""], False), (["n"], False)):
            feed = iter(answers)
            with mock.patch("builtins.input", lambda *_: next(feed)), mock.patch("sys.stderr", io.StringIO()):
                self.assertEqual(al._confirm_narrowing([box], narrow), expected, answers)

    def test_put_refuses_unconfirmed_empty_slot(self) -> None:
        """At PUT time an empty slot the preview did not flag is refused; a confirmed one is written."""
        from api.errors import AppliancePutError

        client, sent = self._client(self._appliance([]))
        with self.assertRaises(AppliancePutError):
            client.update_allow_sources("a1", {"sshServer": [self.ROW]}, overwrite=False)
        self.assertEqual(sent, [])
        client.update_allow_sources("a1", {"sshServer": [self.ROW]}, overwrite=False, narrowing_ok=["sshServer"])
        self.assertEqual(sent[0]["sshServer"]["allowSources"], [self.ROW])

    def test_source_key_keeps_prefix_zero(self) -> None:
        """0.0.0.0/0 keys as prefix 0, the same as the API mixin's key."""
        from api.allow_sources import AllowSourcesMixin
        from tools import allowed_sources as al

        row = {"address": "0.0.0.0", "netmask": 0}
        self.assertEqual(al._source_key(row), ("0.0.0.0", 0, ""))
        self.assertEqual(al._source_key(row), AllowSourcesMixin._allow_source_key(row))


class AllowRulesTests(unittest.TestCase):
    """Prefix 0, lockout skip, E20 detail lines and the per-slot change output."""

    def test_any_address_prefix_zero(self) -> None:
        """0.0.0.0/0 and ::/0 are accepted, kept by the merge and sent; /0 on any other address is still refused."""
        from api.allow_sources import AllowSourcesMixin
        from core.checks import normalize_allow_source

        self.assertEqual(normalize_allow_source({"address": "0.0.0.0", "netmask": "0"}), {"address": "0.0.0.0", "netmask": 0})
        self.assertEqual(normalize_allow_source({"address": "::", "netmask": 0}), {"address": "::", "netmask": 0})
        for bad in ({"address": "192.0.2.3", "netmask": 0}, {"address": "2001:db8::", "netmask": "0"},
                    {"address": "0.0.0.0", "netmask": "-1"}, {"address": "0.0.0.0", "netmask": 33}):
            with self.assertRaises(ValueError, msg=str(bad)):
                normalize_allow_source(bad)
        self.assertEqual(AllowSourcesMixin._allow_source_body({"address": "0.0.0.0", "netmask": 0}),
                         {"address": "0.0.0.0", "netmask": 0})
        import api.appgate as appgate

        client = appgate.AppGateClient("ctrl.example.com", api_version="24")
        client._get_appliance = lambda _id: {"sshServer": {"allowSources": [{"address": "::", "netmask": 0}]}}
        slots = client.peek_allow_slots("a1")
        self.assertEqual(slots["sshServer"]["keys"], {("::", 0, "")})
        self.assertFalse(slots["sshServer"]["empty"])

    def test_lockout_skips_boxes_with_nothing_to_judge(self) -> None:
        """A plan with only Ping never resolves this computer's address."""
        from tools import allowed_sources as al

        box = _box(1, "a1", "preview")
        calls = []
        with mock.patch.object(al, "_outbound_ip", lambda peer: calls.append(peer) or "192.0.2.50"), \
                mock.patch.object(al, "_lockout_peers", lambda t: ["box.example"]):
            al._check_lockout([box], {al._plan_key(box): {"ping": [{"address": "192.0.2.10", "netmask": 32}]}})
        self.assertEqual(calls, [])

    def test_menu6_shows_real_change(self) -> None:
        """Preview lists only new rows per slot; OK line shows added and total; Replace says replaced."""
        from tools import allowed_sources as al

        any4 = {"address": "0.0.0.0", "netmask": 0}
        host = {"address": "192.0.2.10", "netmask": 32}
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            al._print_plan("1.box", "add", {"sshServer": [any4, host], "ping": [any4]},
                           {"sshServer": [host], "ping": []})
        text = out.getvalue()
        self.assertIn("+ 192.0.2.10/32  (already there: 1)", text)
        self.assertIn("already set", text)
        self.assertEqual(al._counts_line({"sshServer": 4}, {"sshServer": [host, any4]}), "SSH +2 (4 total)")
        self.assertEqual(al._counts_line({"sshServer": 3}, None, overwrite=True), "SSH 3 (replaced)")
        self.assertEqual(al._counts_line({"sshServer": 3}), "SSH (3 total)")

    def test_e20_lists_boxes_as_details_by_label(self) -> None:
        """Blocked boxes are '- ...' lines named by label; only the fix line is 'Next:'."""
        from core.utils import HaltError
        from tools import allowed_sources as al

        box = Target(appliance_id="a1", hostname="hit-agr-001_hit_local", collective=1)
        box.status = "preview"
        err = io.StringIO()
        with mock.patch.object(al, "_outbound_ip", lambda peer: "192.0.2.50"), \
                mock.patch.object(al, "_lockout_peers", lambda t: ["box.example"]), mock.patch("sys.stderr", err):
            with self.assertRaises(HaltError):
                al._check_lockout([box], {al._plan_key(box): {"sshServer": [{"address": "192.0.2.10", "netmask": 32}]}})
        text = err.getvalue()
        self.assertIn(f"- This computer (192.0.2.50) would no longer be allowed to SSH to {box.label()}.", text)
        self.assertEqual(text.count("Next:"), 1)

    def test_ok_line_skips_unchanged_slots(self) -> None:
        """Only slots that gained rows are listed, then a count of the rest."""
        from tools import allowed_sources as al

        host = {"address": "192.0.2.10", "netmask": 32}
        line = al._counts_line({"sshServer": 2, "ping": 3, "snmpServer": 3},
                               {"sshServer": [host, host], "ping": [], "snmpServer": []})
        self.assertEqual(line, "SSH +2 (2 total), 2 slot(s) already set")


if __name__ == "__main__":
    unittest.main()
