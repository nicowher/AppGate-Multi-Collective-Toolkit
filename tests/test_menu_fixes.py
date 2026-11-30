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


class SkippedBoxTests(unittest.TestCase):
    """Boxes skipped for health are shown, can be included, and keep menu 4 from recording a password they lack."""

    def test_menu4_collective_with_skipped_box_is_partial(self) -> None:
        """A collective whose only other box was skipped (warning) keeps its old password and names that box."""
        from tools import cz_password as cz

        folder = tempfile.mkdtemp()
        try:
            path = os.path.join(folder, "credentials.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"ssh_password": "old", "collectives": [{"fqdn": "a.example"}]}, fh)
            cols = [{"index": "1", "fqdn": "a.example", "ssh_password_new": "NEW"}]
            done = _box(1, "a1", STATUS_OK)
            skipped = _box(1, "a2", "pending")
            skipped.skip_reason = "not healthy (warning)"
            err = io.StringIO()
            with mock.patch.object(cz, "CREDENTIALS_PATH", path), mock.patch("sys.stderr", err):
                cz._save_passwords({}, cols, [done], [done, skipped])
            with open(path, encoding="utf-8") as fh:
                self.assertNotIn("ssh_password", json.load(fh)["collectives"][0])
            self.assertIn("not healthy (warning)", err.getvalue())
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_select_shows_and_includes_skipped(self) -> None:
        """The skipped box is listed; S1 plus a yes adds it; it then counts in inventory_out too."""
        from core import run

        ok_box = Target(appliance_id="g1", hostname="gw", ssh_fqdn="gw.example", collective=1)
        warn_box = Target(appliance_id="c1", hostname="ctrl", ssh_fqdn="ctrl.example", collective=1,
                          health="warning", skip_reason="not healthy (warning)")

        class _Client:
            """Returns one selectable and one skipped box."""
            fallback_ip = ""
            fqdn = "ctrl.example"

            def list_targets(self, collective, fallback_ip, collective_fqdn, skipped_out=None):
                """Mimic the Controller list."""
                skipped_out.append(warn_box)
                return [ok_box]

        inventory = []
        out = io.StringIO()
        with mock.patch("builtins.input", side_effect=["", "S1", "y"]), mock.patch("sys.stdout", out),                 mock.patch("sys.stderr", io.StringIO()):
            picked = run.select_appliances({1: _Client()}, step="[2/3]", inventory_out=inventory)
        self.assertEqual([t.appliance_id for t in picked], ["g1", "c1"])
        self.assertEqual(warn_box.skip_reason, "")
        self.assertEqual({t.appliance_id for t in inventory}, {"g1", "c1"})
        self.assertIn("Skipped for health", out.getvalue())

    def test_skipped_default_is_none(self) -> None:
        """Enter, a bad token or a No include nothing."""
        from core import run

        box = Target(appliance_id="c1", hostname="ctrl", collective=1, health="warning",
                     skip_reason="not healthy (warning)")
        for answers in (["",], ["S9"], ["S1", "n"]):
            with mock.patch("builtins.input", side_effect=answers), mock.patch("sys.stdout", io.StringIO()),                     mock.patch("sys.stderr", io.StringIO()):
                self.assertEqual(run._offer_skipped([box]), [])


class ReviewNonListSlotTests(unittest.TestCase):
    """A malformed allowed-sources slot is reported, not a crash."""

    def test_true_slot(self) -> None:
        """"ssh": true gives one line and no exception."""
        lines = ce.describe_changes({}, {"allowed_sources": {"all": {"ssh": True}}})
        self.assertIn("    all > ssh: not a list (bool); edit or delete it", lines)


class SamePasswordRunTests(unittest.TestCase):
    """Menu 4 with ssh_password == ssh_password_new: boxes on it are skipped, a rejecting box is fixed after the prompt."""

    def _run(self, boxes, box_passwords, typed, col_pw="Target-Pass-12345!", new_pw="Target-Pass-12345!"):
        """Run menu 4's live step on fake boxes; box_passwords maps appliance id -> the password the box has."""
        from tools import cz_password as cz
        import ssh.client as sc

        changed = []

        class _FakeCz:
            """Stands in for SSH: logs in only with the box's current password."""

            def __init__(self, user, password):
                self.password = password

            def check_login(self, target, error="x"):
                if box_passwords[target.appliance_id] != self.password:
                    raise ValueError(f"{error} (auth) ({target.appliance_id})")
                return "cz"

            def set_password(self, target, new):
                if box_passwords[target.appliance_id] != self.password:
                    raise ValueError(f"cz password change failed (auth) ({target.appliance_id})")
                box_passwords[target.appliance_id] = new
                changed.append(target.appliance_id)
                return "STEP_DONE"

            def verify_login(self, target):
                return box_passwords[target.appliance_id] == self.password

        cols = [{"index": "1", "fqdn": "a.example", "ssh_username": "cz",
                 "ssh_password": col_pw, "ssh_password_new": new_pw}]
        with mock.patch.object(cz, "CzPassword", _FakeCz),                 mock.patch.object(cz, "iter_primed_targets", lambda t, c: iter(t)),                 mock.patch.object(cz, "CZ_PASSWORD_VERIFY_DELAY", 0),                 mock.patch.object(sc, "prompt_retry_ssh_password", side_effect=typed),                 mock.patch.object(sc, "_auth_retry_allowed", lambda: True),                 mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            cz._apply_live(boxes, cols)
        return changed

    def test_same_password_skips_and_fixes_stragglers(self) -> None:
        """b1 already has it (no change); b2 rejects it, the typed password logs in and the new one is set."""
        b1 = _box(1, "b1", "pending")
        b2 = _box(1, "b2", "pending")
        pw = {"b1": "Target-Pass-12345!", "b2": "Old-Pass-0000!"}
        changed = self._run([b1, b2], pw, typed=["Old-Pass-0000!"])
        self.assertEqual(changed, ["b2"])
        self.assertEqual((b1.status, b2.status), (STATUS_OK, STATUS_OK))
        self.assertEqual(pw, {"b1": "Target-Pass-12345!", "b2": "Target-Pass-12345!"})

    def test_wrong_typed_password_fails_that_box_only(self) -> None:
        """A wrong answer at the prompt leaves that box failed and unchanged; the other box is still fine."""
        b1 = _box(1, "b1", "pending")
        b2 = _box(1, "b2", "pending")
        pw = {"b1": "Target-Pass-12345!", "b2": "Old-Pass-0000!"}
        changed = self._run([b1, b2], pw, typed=["Wrong-Guess-111!"])
        self.assertEqual(changed, [])
        self.assertEqual((b1.status, b2.status), (STATUS_OK, STATUS_FAILED))

    def test_normal_rotation_unchanged(self) -> None:
        """A new password different from the current one is set on every box, as before."""
        b1 = _box(1, "b1", "pending")
        pw = {"b1": "Old-Pass-0000!"}
        changed = self._run([b1], pw, typed=[], col_pw="Old-Pass-0000!", new_pw="New-Pass-99999!")
        self.assertEqual(changed, ["b1"])
        self.assertEqual(b1.status, STATUS_OK)


class NtpKeyLineTests(unittest.TestCase):
    """Menu 5 step 4: pull, restart, confirm the customization's keyed line, then require authenticated sync."""

    LINE = "server 192.0.2.99 key 99 iburst maxpoll 10 version 4"
    SYNCED = ("Remote address  : 192.0.2.99\nLeap status     : Normal\nStratum         : 3\n"
              "Authenticated   : {auth}\nTotal TX        : 4\nTotal RX        : 4\nTotal valid RX  : 4\n")

    def test_has_key_line(self) -> None:
        """The live line matches; a line without the key, another key number or no version 4 does not."""
        from tools import ntp

        self.assertTrue(ntp._has_key_line(self.LINE, "192.0.2.99", "99"))
        self.assertFalse(ntp._has_key_line("server 192.0.2.99 iburst", "192.0.2.99", "99"))
        self.assertFalse(ntp._has_key_line(self.LINE, "192.0.2.99", "7"))
        self.assertFalse(ntp._has_key_line("server 192.0.2.99 key 99 iburst", "192.0.2.99", "99"))

    def _run(self, conf_seq, auth="Yes", keyed=True):
        """Run step 4 on one fake box; conf_seq is what chrony.conf shows after each restart."""
        from tools import ntp
        import ssh.client as sc

        calls = {"pull": 0, "restart": 0}
        conf = iter(conf_seq)

        class _FakeNtp:
            """A box whose customization adds the keyed line only once the key has arrived."""

            def __init__(self, user, password):
                pass

            def pull_configuration(self, t):
                calls["pull"] += 1
                return "Pulling appliance configuration from controller"

            def restart_customization(self, t):
                calls["restart"] += 1

            def chrony_server_lines(self, t):
                return next(conf)

            def burst(self, t):
                return "200 OK"

            def ntpdata(self, t, servers):
                return self.SYNCED

        _FakeNtp.SYNCED = self.SYNCED.format(auth=auth)
        server = {"hostname": "192.0.2.99", "keyType": "SHA512", "keyNo": "99", "key": "k"} if keyed             else {"hostname": "192.0.2.99"}
        cols = [{"index": "1", "ssh_username": "cz", "ssh_password": "x", "ntp_servers": [server]}]
        # Step 3 (the PUT) already marked the box OK; step 4 only marks failures.
        box = _box(1, "b1", STATUS_OK)
        with mock.patch.object(ntp, "NtpSsh", _FakeNtp), mock.patch.object(ntp.time, "sleep", lambda s: None),                 mock.patch.object(ntp, "NTP_VERIFY_DELAY", 0), mock.patch.object(ntp, "NTP_VERIFY_TIMEOUT", 0),                 mock.patch.object(ntp, "NTP_KEY_LINE_ATTEMPTS", 3),                 mock.patch.object(sc, "_auth_retry_allowed", lambda: False),                 mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            ntp._restart_and_verify([box], {}, cols)
        return box, calls

    def test_line_appears_on_second_attempt(self) -> None:
        """Missing after the first restart, present after the second: pulled and restarted twice, then OK."""
        box, calls = self._run(["server 192.0.2.99 iburst", self.LINE])
        self.assertEqual((calls["pull"], calls["restart"]), (2, 2))
        self.assertEqual(box.status, STATUS_OK)

    def test_line_never_appears(self) -> None:
        """Never added: the box fails E17 with the customization named, after the set number of attempts."""
        box, calls = self._run(["server 192.0.2.99 iburst"] * 3)
        self.assertEqual(calls["restart"], 3)
        self.assertEqual((box.status, box.code), (STATUS_FAILED, "E17"))
        self.assertIn("customization did not add the keyed NTP line", box.error + box.detail)

    def test_in_sync_but_not_authenticated(self) -> None:
        """The keyed line is there but chrony syncs without the key: fails instead of passing."""
        box, _ = self._run([self.LINE], auth="No")
        self.assertEqual(box.status, STATUS_FAILED)
        self.assertIn("not authenticated", box.error + box.detail)

    def test_no_key_works_as_before(self) -> None:
        """A server without a key: one pull and restart, no line check, in sync = OK."""
        box, calls = self._run([], auth="No", keyed=False)
        self.assertEqual((calls["pull"], calls["restart"]), (1, 1))
        self.assertEqual(box.status, STATUS_OK)


class NtpVersionTests(unittest.TestCase):
    """7.0 (v25): keyed servers get version 4 in the PUT; 6.7 (v24) does not; unmanaged fields are kept."""

    def _put(self, peer: str, existing: list, overwrite: bool = True) -> list:
        """Run update_ntp_servers on a fake appliance and return the servers it would PUT."""
        import api.appgate as appgate
        import api.ntp as ntp_api

        client = appgate.AppGateClient("ctrl.example.com", api_version=peer)
        sent = {}
        appliance = {"id": "a1", "name": "box", "ntp": {"servers": existing}}
        with mock.patch.object(client, "_get_appliance", lambda aid: json.loads(json.dumps(appliance))),                 mock.patch.object(client, "note_rollback", lambda *a, **k: None),                 mock.patch.object(ntp_api, "write_replaced_snapshot", lambda *a, **k: None),                 mock.patch.object(client, "_sanitize_appliance_for_put", lambda body: body),                 mock.patch.object(client, "_assert_put_safe", lambda *a, **k: None),                 mock.patch.object(client, "_put_appliance_body", lambda body, what: sent.update(body=body)),                 mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            client.update_ntp_servers("a1", [
                {"hostname": "192.0.2.99", "keyType": "SHA512", "keyNo": "99", "key": "abcd"},
                {"hostname": "192.0.2.50"},
            ], overwrite=overwrite)
        return sent["body"]["ntp"]["servers"]

    def test_v25_keyed_gets_version_4(self) -> None:
        """Only the keyed server gets version 4 on a v25 Controller."""
        rows = {r["hostname"]: r for r in self._put("25", [])}
        self.assertEqual(rows["192.0.2.99"].get("version"), 4)
        self.assertNotIn("version", rows["192.0.2.50"])

    def test_v24_never_gets_version(self) -> None:
        """A v24 Controller has no such field, so it is never sent."""
        rows = self._put("24", [])
        self.assertTrue(all("version" not in r for r in rows))

    def test_overwrite_keeps_unmanaged_fields(self) -> None:
        """A version (or any other field) already on a kept server survives an Overwrite; a dropped server is gone."""
        existing = [{"hostname": "192.0.2.50", "version": 4, "extra": "x"}, {"hostname": "192.0.2.77"}]
        rows = {r["hostname"]: r for r in self._put("24", existing)}
        self.assertEqual(rows["192.0.2.50"].get("version"), 4)
        self.assertEqual(rows["192.0.2.50"].get("extra"), "x")
        self.assertNotIn("192.0.2.77", rows)

    def test_v25_step4_skips_line_check(self) -> None:
        """On a v25 box step 4 never looks for the 6.7 customization line; authenticated sync passes it."""
        from tools import ntp
        import ssh.client as sc

        class _FakeNtp:
            """A 7.0 box: no customization line to read."""

            def __init__(self, user, password):
                pass

            def pull_configuration(self, t):
                return "ok"

            def restart_customization(self, t):
                return ""

            def chrony_server_lines(self, t):
                raise AssertionError("line check must not run on v25")

            def burst(self, t):
                return "200 OK"

            def ntpdata(self, t, servers):
                return NtpKeyLineTests.SYNCED.format(auth="Yes")

        cols = [{"index": "1", "ssh_username": "cz", "ssh_password": "x",
                 "ntp_servers": [{"hostname": "192.0.2.99", "keyType": "SHA512", "keyNo": "99", "key": "k"}]}]
        box = _box(1, "b1", STATUS_OK)
        v25 = type("Client", (), {"api_version": "25", "strip_ntp_keys": lambda self, aid: False})()
        with mock.patch.object(ntp, "NtpSsh", _FakeNtp), mock.patch.object(ntp.time, "sleep", lambda s: None),                 mock.patch.object(ntp, "NTP_VERIFY_DELAY", 0), mock.patch.object(ntp, "NTP_VERIFY_TIMEOUT", 0),                 mock.patch.object(sc, "_auth_retry_allowed", lambda: False),                 mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            ntp._restart_and_verify([box], {1: v25}, cols)
        self.assertEqual(box.status, STATUS_OK)


class CheckStatusRightTests(unittest.TestCase):
    """7.0 (v25) needs Check Status on Appliance for health; 6.7 (v24) does not."""

    def _rights(self, peer: str, privs):
        """check_rights on a fake Controller where every View probe answers 200."""
        import api.appgate as appgate

        reply = type("R", (), {"status_code": 200, "text": ""})()
        http = type("Http", (), {"get": staticmethod(lambda *a, **k: reply)})()
        client = appgate.AppGateClient("ctrl.example.com", api_version=peer)
        client.login_privileges = privs
        with mock.patch.object(appgate, "_http", lambda: http), mock.patch.object(client, "_verify", lambda: True):
            return {r["right"]: r for r in client.check_rights()}

    def test_v25_missing_and_present(self) -> None:
        """Missing on v25 is MISSING with the n/a note; "Check Status" in any spelling counts."""
        base = [{"type": "View", "target": "Appliance", "scope": {"all": True}},
                {"type": "Edit", "target": "Appliance", "scope": {"all": True}}]
        missing = self._rights("25", base)["Check Status Appliance"]
        self.assertFalse(missing["ok"])
        self.assertIn("n/a", missing["note"])
        for spelling in ("Check Status", "CheckStatus", "check_status"):
            got = self._rights("25", base + [{"type": spelling, "target": "Appliance", "scope": {"all": True}}])
            self.assertTrue(got["Check Status Appliance"]["ok"], spelling)
        self.assertTrue(self._rights("25", [{"type": "All", "target": "All", "scope": {"all": True}}])
                        ["Check Status Appliance"]["ok"])

    def test_v24_not_needed(self) -> None:
        """On v24 the line says not needed, even without the right."""
        got = self._rights("24", [{"type": "Edit", "target": "Appliance", "scope": {"all": True}}])
        self.assertTrue(got["Check Status Appliance"]["ok"])
        self.assertIn("not needed", got["Check Status Appliance"]["note"])


class StatusNoteTests(unittest.TestCase):
    """The n/a note names the missing Check Status right on v25 when the login reply shows it is absent."""

    def _note(self, privs) -> str:
        """Run get_appliance_status on a v25 client whose Controller answers n/a for every box."""
        import api.appgate as appgate

        client = appgate.AppGateClient("ctrl-na.example.com", api_version="25")
        client.login_privileges = privs
        rows = [{"id": "a1", "name": "box", "status": "n/a"}]
        err = io.StringIO()
        with mock.patch.object(client, "_paged_get", lambda *a, **k: list(rows)),                 mock.patch("sys.stderr", err), mock.patch("sys.stdout", io.StringIO()):
            client.get_appliance_status()
        return err.getvalue()

    def test_missing_right_named(self) -> None:
        """No Check Status in the role: the note says to add it."""
        text = self._note([{"type": "View", "target": "Appliance", "scope": {"all": True}}])
        self.assertIn("no Check Status on Appliance", text)

    def test_right_present_keeps_general_hint(self) -> None:
        """With the right (or unknown rights) the general Admin UI hint stays."""
        text = self._note([{"type": "Check Status", "target": "Appliance", "scope": {"all": True}}])
        self.assertIn("Check the appliance status in this Controller's Admin UI", text)
        self.assertIn("Check the appliance status", self._note(None))


if __name__ == "__main__":
    unittest.main()
