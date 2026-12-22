"""Third batch: menu 4 save, SSH drop mid-step, per-server NTP verify, walk at the user's level, typed-ahead keys, stopped runs, NTP change list, small prompt and wording fixes.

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
        import core.credfile as credfile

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
                    mock.patch.object(credfile, "BACKUP_FOLDER", backups), \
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


class PoolProbeTests(unittest.TestCase):
    """A pooled session that cannot open a channel is replaced by a new login; the work runs once."""

    def test_dead_pool_session_relogs(self) -> None:
        import ssh.client as sc

        dead = mock.MagicMock()
        dead.get_transport.return_value.is_active.return_value = True
        dead.get_transport.return_value.open_session.side_effect = EOFError()
        fresh = mock.MagicMock()
        calls = []
        session = sc.SSHSession("cz", "pw")
        with mock.patch.object(sc, "_pool_take", lambda key: dead), \
                mock.patch.object(sc, "_POOL", {}), \
                mock.patch.object(sc, "_pool_put", lambda key, c: False), \
                mock.patch.object(sc.paramiko, "SSHClient", lambda: fresh), \
                mock.patch.object(sc, "_negotiated_ssh", lambda t: ""), \
                mock.patch.object(session, "_apply_host_key_policy", lambda c: None), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            result = session._with_ssh("192.0.2.1", lambda c: calls.append(c) or "ok")
        self.assertEqual(result, "ok")
        self.assertEqual(calls, [fresh])
        fresh.connect.assert_called_once()
        dead.close.assert_called()


class NtpSharedCheckTests(unittest.TestCase):
    """One sources read per try; every server judged on its own text."""

    def test_sources_read_once(self) -> None:
        from ssh import ntp as sntp

        cmds = []
        numeric = "^* 192.0.2.4   2 6 377 1 +1us[+1us] +/- 1ms\n^* 192.0.2.5   2 6 377 1 +1us[+1us] +/- 1ms\n"
        named = "^* a.example   2 6 377 1 +1us[+1us] +/- 1ms\n^* b.example   2 6 377 1 +1us[+1us] +/- 1ms\n"

        def _run(client, cmd, **kw):
            cmds.append(cmd)
            if cmd.endswith("-n sources"):
                return numeric
            if cmd.endswith("-N sources"):
                return named
            return "ntpdata " + cmd.split()[-1]

        s = sntp.NtpSsh("cz", "pw")
        with mock.patch.object(s, "_run", _run), \
                mock.patch.object(s, "_with_ssh_endpoints", lambda host, fn, error="": fn(object())):
            out = s.ntpdata_each("box", [{"hostname": "a.example"}, {"hostname": "b.example"}])
        self.assertEqual(sum(c.endswith("sources") for c in cmds), 2)
        self.assertIn("ntpdata 192.0.2.4", out["a.example"])
        self.assertNotIn("ntpdata 192.0.2.5", out["a.example"])
        self.assertIn("ntpdata 192.0.2.5", out["b.example"])


class TypeAheadTests(unittest.TestCase):
    """Keys typed during a step are dropped before a prompt on a console; piped input is kept."""

    def test_piped_input_untouched(self) -> None:
        from core import typeahead

        piped = io.StringIO("y\n")
        with mock.patch.object(typeahead.sys, "stdin", piped):
            typeahead.flush_typeahead()
        self.assertEqual(piped.read(), "y\n")

    def test_console_keys_drained(self) -> None:
        from core import typeahead

        tty = mock.MagicMock()
        tty.isatty.return_value = True
        waiting = ["\r", "\r", "y"]
        fake = mock.MagicMock()
        fake.kbhit.side_effect = lambda: bool(waiting)
        fake.getwch.side_effect = lambda: waiting.pop(0)
        with mock.patch.object(typeahead.sys, "stdin", tty), \
                mock.patch.object(typeahead.sys, "platform", "win32"), \
                mock.patch.dict(sys.modules, {"msvcrt": fake}):
            typeahead.flush_typeahead()
        self.assertEqual(waiting, [])

    def test_prompt_flushes_first(self) -> None:
        from core import ui

        order = []
        with mock.patch.object(ui, "flush_typeahead", lambda: order.append("flush")), \
                mock.patch.object(ui, "_builtin_input", lambda p="": order.append("ask") or "x"):
            self.assertEqual(ui.input("? "), "x")
        self.assertEqual(order, ["flush", "ask"])

    def test_getpass_flushes_first(self) -> None:
        from core import typeahead

        order = []
        with mock.patch.object(typeahead, "flush_typeahead", lambda: order.append("flush")), \
                mock.patch.object(typeahead._getpass_mod, "getpass", lambda p="": order.append("ask") or "pw"):
            self.assertEqual(typeahead.getpass("pw: "), "pw")
        self.assertEqual(order, ["flush", "ask"])


class StopMarkingTests(unittest.TestCase):
    """A stopped run never leaves a box OK that is mid-change or unchecked."""

    def _box(self, name: str, status: str = "") -> "object":
        from core.inventory import Target

        box = Target(appliance_id=name, hostname=name, collective=1)
        if status:
            box.status = status
        return box

    def test_still_running_box_failed_and_left_for_menu(self) -> None:
        import threading

        from core import batch
        from core.inventory import STATUS_FAILED, STATUS_OK

        started, release = threading.Event(), threading.Event()
        box = self._box("a1", STATUS_OK)

        def _worker(target):
            started.set()
            release.wait(5)

        def _targets():
            yield box
            started.wait(5)
            raise KeyboardInterrupt  # first Ctrl+C, while the box is still working

        def _second_ctrl_c(*a, **k):
            raise KeyboardInterrupt  # ends the wait for the running box

        batch.take_background()
        try:
            with mock.patch.object(batch, "stop_pool_early", _second_ctrl_c), \
                    mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
                with self.assertRaises(KeyboardInterrupt):
                    batch.run_target_batch(_targets(), _worker, 2, lambda t, e: None)
            self.assertEqual(box.status, STATUS_FAILED)
            self.assertEqual(box.code, "E26")
            self.assertEqual([t for t, _f in batch.take_background()], [box])
        finally:
            release.set()

    def test_cancelled_box(self) -> None:
        from concurrent.futures import Future

        from core import batch
        from core.inventory import STATUS_FAILED, STATUS_OK, STATUS_PENDING

        changed, untouched = self._box("a1", STATUS_OK), self._box("a2", STATUS_PENDING)
        futs = {}
        for box in (changed, untouched):
            fut = Future()
            fut.cancel()
            futs[fut] = box
        with mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            batch._mark_unfinished(futs, set(), lambda t, e: None)
        self.assertEqual(changed.status, STATUS_FAILED)
        self.assertEqual(changed.code, "E26")
        self.assertEqual(untouched.status, STATUS_PENDING)

    def test_menu1_unwalked_box(self) -> None:
        from core.inventory import STATUS_FAILED, STATUS_OK, STATUS_PENDING
        from tools import snmp_credentials as sc

        unwalked, walked, pending = self._box("a1", STATUS_OK), self._box("a2", STATUS_OK), self._box("a3", STATUS_PENDING)
        walked.walk_ok = True
        with mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            sc._fail_unverified([unwalked, walked, pending])
        self.assertEqual((unwalked.status, unwalked.code), (STATUS_FAILED, "E26"))
        self.assertIn("menu 2", unwalked.error)
        self.assertEqual(walked.status, STATUS_OK)
        self.assertEqual(pending.status, STATUS_PENDING)

    def test_ntp_stop_before_check(self) -> None:
        from core.inventory import STATUS_FAILED, STATUS_OK
        from tools import ntp

        checked, unchecked = self._box("a1"), self._box("a2")

        def _push(selected, *a, **k):
            for t in selected:
                t.status = STATUS_OK
            return selected

        def _verify(live, *a, **k):
            ntp._VERIFIED.add((1, "a1"))
            raise KeyboardInterrupt

        with mock.patch.object(ntp, "_push_live", _push), mock.patch.object(ntp, "_restart_and_verify", _verify), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(KeyboardInterrupt):
                ntp._apply([checked, unchecked], {}, [], overwrite=False, dry_run=False)
        self.assertEqual(checked.status, STATUS_OK)
        self.assertEqual((unchecked.status, unchecked.code), (STATUS_FAILED, "E26"))
        self.assertIn("menu 5", unchecked.error)


class NtpChangeListTests(unittest.TestCase):
    """The menu 5 preview names removed servers and key changes; dropping a key needs a typed YES."""

    CURRENT = [
        {"hostname": "192.0.2.99", "keyType": "SHA256", "keyNo": "99", "has_key": False},
        {"hostname": "a.example", "keyType": "", "keyNo": "", "has_key": False},
        {"hostname": "c.example", "keyType": "", "keyNo": "", "has_key": False},
    ]

    def test_overwrite_shows_removal_and_key_drop(self) -> None:
        from tools.ntp import _ntp_changes

        lines, drops = _ntp_changes(self.CURRENT, [{"hostname": "192.0.2.99"}, {"hostname": "a.example"}], True)
        self.assertIn("remove c.example", lines)
        self.assertIn("192.0.2.99: key SHA256 #99 -> none", lines)
        self.assertEqual(drops, ["192.0.2.99"])

    def test_overwrite_key_change_and_add(self) -> None:
        from tools.ntp import _ntp_changes

        servers = [{"hostname": "192.0.2.99", "keyType": "SHA512", "keyNo": 5, "key": "k"},
                   {"hostname": "a.example"}, {"hostname": "c.example"}, {"hostname": "d.example"}]
        lines, drops = _ntp_changes(self.CURRENT, servers, True)
        self.assertIn("192.0.2.99: key SHA256 #99 -> SHA512 #5", lines)
        self.assertIn("add d.example", lines)
        self.assertFalse(any(line.startswith("remove") for line in lines))
        self.assertEqual(drops, [])

    def test_add_never_removes_but_name_only_drops_key(self) -> None:
        from tools.ntp import _ntp_changes

        lines, drops = _ntp_changes(self.CURRENT, [{"hostname": "192.0.2.99"}], False)
        self.assertFalse(any(line.startswith("remove") for line in lines))
        self.assertEqual(drops, ["192.0.2.99"])

    def test_same_list_says_so(self) -> None:
        from tools.ntp import _ntp_changes

        servers = [{"hostname": "192.0.2.99", "keyType": "SHA256", "keyNo": "99", "key": "k"},
                   {"hostname": "a.example"}, {"hostname": "c.example"}]
        lines, drops = _ntp_changes(self.CURRENT, servers, True)
        self.assertEqual(len(lines), 1)
        self.assertIn("same servers", lines[0])
        self.assertEqual(drops, [])

    def _confirm(self, answers: list, drops: bool) -> tuple:
        from core.inventory import Target
        from tools import ntp

        box = Target(appliance_id="a1", hostname="a1", collective=1)
        ntp._KEY_DROPS.clear()
        if drops:
            ntp._KEY_DROPS[(1, "a1")] = ["192.0.2.99"]
        asked = []

        def _input(prompt=""):
            asked.append(prompt)
            return answers.pop(0)

        with mock.patch("builtins.input", _input), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            result = ntp._confirm([box])
        ntp._KEY_DROPS.clear()
        return result, asked

    def test_confirm_key_drop_needs_yes(self) -> None:
        result, asked = self._confirm(["y", "n"], drops=True)
        self.assertFalse(result)
        self.assertEqual(len(asked), 2)
        result, _ = self._confirm(["y", "YES"], drops=True)
        self.assertTrue(result)

    def test_confirm_plain_when_no_key_drop(self) -> None:
        result, asked = self._confirm(["y"], drops=False)
        self.assertTrue(result)
        self.assertEqual(len(asked), 1)


class EasyFixTests(unittest.TestCase):
    """Small wording and prompt fixes: settings numbers, cancel prompts, menu 4 report, walk hints, wide rows."""

    def test_settings_non_number(self) -> None:
        from tools import settings

        with self.assertRaises(ValueError) as cm:
            settings._parse_int("abc", 5, "SSH_TIMEOUT")
        self.assertIn("whole number", str(cm.exception))
        self.assertIn("1-600", str(cm.exception))
        self.assertNotIn("invalid literal", str(cm.exception))

    def test_cancel_prompt_at_prompt_says_restart(self) -> None:
        import main

        asked = []
        with mock.patch("builtins.input", lambda p="": asked.append(p) or "n"):
            main._ask_cancel_job(at_prompt=True)
            main._ask_cancel_job()
        self.assertIn("N starts this tool again", asked[0])
        self.assertNotIn("N starts", asked[1])

    def test_ctrl_c_after_confirmed_cancel_asks_nothing(self) -> None:
        import main
        from core.utils import OperatorStop

        main._cancel_confirmed = True
        try:
            with mock.patch.object(main, "_ask_cancel_job", side_effect=AssertionError("asked")), \
                    mock.patch("sys.stderr", io.StringIO()):
                with self.assertRaises(OperatorStop):
                    main._sigint_confirm_cancel(2, None)
        finally:
            main._cancel_confirmed = False

    def test_menu4_preview_login_ok_null(self) -> None:
        from core.inventory import STATUS_PREVIEW, Target
        from tools import cz_password as cz

        box = Target(appliance_id="a1", hostname="a1", collective=1)
        box.status = STATUS_PREVIEW
        seen = {}
        with mock.patch.object(cz, "WRITE_RUN_REPORT", True), \
                mock.patch.object(cz, "write_json_report", lambda name, rep: seen.update(rep)):
            cz._emit_report([], [box], dry_run=True, started_at="t")
        self.assertIsNone(seen["targets"][0]["login_ok"])

    def test_walk_hints_match_failure(self) -> None:
        from core.inventory import STATUS_FAILED, Target
        from tools import snmp_walk

        box = Target(appliance_id="a1", hostname="a1", collective=1)
        box.status = STATUS_FAILED
        box.error = "SNMP walk failed for user SW: Unknown USM user"
        hints = snmp_walk._walk_hints([box])
        self.assertTrue(any("menu 1" in h for h in hints))
        self.assertFalse(any("CFB" in h for h in hints))
        box.error = "SNMP walk failed for user SW: pysnmp import failed"
        self.assertTrue(any("CFB" in h for h in snmp_walk._walk_hints([box])))

    def test_details_line_not_repeated(self) -> None:
        import config
        from core.inventory import Target
        from core.run import fail_box

        box = Target(appliance_id="a1", hostname="a1", collective=1)
        err = io.StringIO()
        with mock.patch.object(config, "DEBUG", True), mock.patch("sys.stderr", err), \
                mock.patch("sys.stdout", io.StringIO()):
            fail_box(box, "same text", "same text", "E10")
            fail_box(box, "short", "longer technical text", "E10")
        self.assertEqual(err.getvalue().count("Details:"), 1)

    def test_replace_fresh_rows_skip_rows_on_box(self) -> None:
        from core.inventory import Target
        from tools import allowed_sources as al

        box = Target(appliance_id="a1", hostname="a1", collective=1)
        key = al._plan_key(box)
        wide = {"address": "0.0.0.0", "netmask": 0, "nic": ""}
        new_wide = {"address": "::", "netmask": 0, "nic": ""}
        plan = {key: {"sshServer": [wide, new_wide]}}
        client = mock.MagicMock()
        client.peek_allow_slots.return_value = {"sshServer": {"empty": False, "keys": {al._source_key(wide)}}}
        fresh = {}
        with mock.patch.object(al, "_plan_all", lambda sel, cols: plan), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            al._preview([box], {1: client}, [], {}, overwrite=True, fresh=fresh)
        self.assertEqual(fresh[key]["sshServer"], [new_wide])
        self.assertEqual(len(al._wide_rows(fresh)), 1)


class SecondEasyBatchTests(unittest.TestCase):
    """One try per SSH address, NTP stops on a missing chrony source, client profile right without portals."""

    def test_same_ip_tried_once(self) -> None:
        import ssh.client as sc

        tried = []
        session = sc.SSHSession("cz", "pw")

        def _try(addr, fn, fresh=False):
            tried.append(addr)
            session._ssh_fail_kind = "network"
            return None

        names = {"box.example": ["192.0.2.1"], "192.0.2.1": ["192.0.2.1"], "192.0.2.2": ["192.0.2.2"]}
        with mock.patch.object(sc, "_resolved_addrs", lambda a: names.get(a)), \
                mock.patch.object(sc, "_login_allowed", lambda a, p: True), \
                mock.patch.object(session, "_with_ssh", _try), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(ValueError):
                session._with_ssh_endpoints(["box.example", "192.0.2.1", "192.0.2.2"], lambda c: None)
        self.assertEqual(tried, ["box.example", "192.0.2.2"])

    def test_ntp_stops_on_no_such_source(self) -> None:
        from core.inventory import STATUS_FAILED, STATUS_OK, Target
        from tools import ntp

        box = Target(appliance_id="a1", hostname="a1", collective=1)
        box.status = STATUS_OK
        col = {"index": "1", "ssh_username": "cz", "ssh_password": "pw", "ntp_servers": [{"hostname": "192.0.2.9"}]}
        session = mock.MagicMock()
        session.ntpdata_each.return_value = {"192.0.2.9": "503 No such source"}

        def _batch(targets, fn, conc, on_fail):
            for t in targets:
                try:
                    fn(t)
                except Exception as exc:  # noqa: BLE001
                    on_fail(t, exc)

        with mock.patch.object(ntp, "NtpSsh", lambda *a, **k: session), \
                mock.patch.object(ntp, "collective_for_target", lambda t, c: col), \
                mock.patch.object(ntp, "run_ssh_batch", _batch), \
                mock.patch.object(ntp.time, "sleep", lambda s: None), \
                mock.patch.object(ntp, "NTP_VERIFY_TIMEOUT", 600), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            ntp._restart_and_verify([box], {}, [col])
        self.assertEqual(session.ntpdata_each.call_count, ntp.NTP_NO_SOURCE_TRIES)
        self.assertEqual((box.status, box.code), (STATUS_FAILED, "E17"))
        self.assertIn("no source for 192.0.2.9", box.error)

    def test_client_profile_not_needed_without_portal(self) -> None:
        from api.appgate import AppGateClient

        client = AppGateClient.__new__(AppGateClient)
        rights = [{"right": "View Client Profile", "ok": False, "note": "missing (HTTP 403)"}]
        with mock.patch.object(client, "_paged_get", lambda path: [{"gateway": {"enabled": True}}]):
            client._client_profile_if_no_portal(rights)
        self.assertTrue(rights[0]["ok"])
        self.assertIn("no portal", rights[0]["note"])
        rights = [{"right": "View Client Profile", "ok": False, "note": "missing (HTTP 403)"}]
        with mock.patch.object(client, "_paged_get", lambda path: [{"portal": {"enabled": True}}]):
            client._client_profile_if_no_portal(rights)
        self.assertFalse(rights[0]["ok"])
        self.assertIn("1 portal", rights[0]["note"])


class DottedPathRollbackTests(unittest.TestCase):
    """The rollback and the backup resolve "snmpServer.snmpd.conf" the same way; a miss is a failed rollback."""

    def test_keys_with_dot(self) -> None:
        from core.docpath import doc_path_keys

        doc = {"snmpServer": {"enabled": True, "snmpd.conf": "old"}}
        self.assertEqual(doc_path_keys(doc, "snmpServer.snmpd.conf"), ["snmpServer", "snmpd.conf"])
        self.assertEqual(doc_path_keys(doc, "snmpServer.enabled"), ["snmpServer", "enabled"])
        self.assertIsNone(doc_path_keys(doc, "snmpServer.missing"))
        self.assertIsNone(doc_path_keys({"a": "text"}, "a.b"))

    def test_rollback_restores_snmpd_conf(self) -> None:
        from api.appgate import _copy_saved_path

        saved = {"snmpServer": {"enabled": True, "snmpd.conf": "old conf"}}
        fresh = {"snmpServer": {"enabled": True, "snmpd.conf": "new conf"}}
        _copy_saved_path(saved, fresh, "snmpServer.snmpd.conf")
        self.assertEqual(fresh["snmpServer"]["snmpd.conf"], "old conf")

    def test_field_absent_before_is_removed(self) -> None:
        from api.appgate import _copy_saved_path

        saved = {"snmpServer": {"enabled": False}}
        fresh = {"snmpServer": {"enabled": True, "snmpd.conf": "new conf"}}
        _copy_saved_path(saved, fresh, "snmpServer.snmpd.conf")
        self.assertNotIn("snmpd.conf", fresh["snmpServer"])

    def test_unrestorable_field_raises(self) -> None:
        from api import appgate
        from api.errors import AppliancePutError

        saved = {"snmpServer": {"snmpd.conf": "old conf"}}
        fresh = {"snmpServer": {"snmpd.conf": "new conf"}}
        with mock.patch.object(appgate, "doc_path_set", lambda doc, keys, value: None):
            with self.assertRaises(AppliancePutError):
                appgate._copy_saved_path(saved, fresh, "snmpServer.snmpd.conf")

    def test_rollback_prior_reports_failure(self) -> None:
        from core.inventory import STATUS_FAILED, STATUS_OK, Target
        from core.run import rollback_prior

        box = Target(appliance_id="a1", hostname="a1", collective=1)
        box.status = STATUS_OK
        client = mock.MagicMock()
        client.restore_noted.side_effect = RuntimeError("rollback could not restore snmpServer.snmpd.conf")
        with mock.patch("sys.stderr", io.StringIO()):
            rollback_prior([(box, client)])
        self.assertEqual(box.status, STATUS_FAILED)
        self.assertIn("rollback failed", box.error)

    def test_backup_slice_unchanged(self) -> None:
        from core.reports import _pick_paths

        body = {"id": "a1", "name": "box", "version": 3, "other": 1,
                "snmpServer": {"enabled": True, "snmpd.conf": "conf", "x": 2}}
        out = _pick_paths(body, ("snmpServer.snmpd.conf", "snmpServer.enabled", "ntp.servers"))
        self.assertEqual(out, {"id": "a1", "name": "box", "version": 3,
                               "snmpServer": {"enabled": True, "snmpd.conf": "conf"}})


class ThirdEasyBatchTests(unittest.TestCase):
    """OID arcs, peer version, CA cleanup, port hints, menu 4 save, NTP key type, collectives rows, key drops, Replace read, Q."""

    def test_oid_arc_cap(self) -> None:
        from core.snmp_model import normalize_oid

        self.assertEqual(normalize_oid("1.3.4294967295"), "1.3.4294967295")
        for bad in ("1." + "9" * 20, "1.4294967296"):
            with self.assertRaises(ValueError):
                normalize_oid(bad)
        self.assertEqual(normalize_oid("1.0003"), "1.3")

    def test_dir_has_entries(self) -> None:
        from core.vendor import _dir_has_entries

        folder = tempfile.mkdtemp()
        try:
            self.assertFalse(_dir_has_entries(folder))
            open(os.path.join(folder, "x"), "w").close()
            self.assertTrue(_dir_has_entries(folder))
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_converted_pem_registered_before_check(self) -> None:
        from core import ca_pin

        folder = tempfile.mkdtemp()
        try:
            calls = []

            def _reject(path, directory=False):
                calls.append(path)
                if not directory:
                    raise ca_pin.CaPinError("loose")

            before = list(ca_pin._converted_pems)
            with mock.patch.object(ca_pin, "REPO_ROOT", folder), mock.patch.object(ca_pin, "_reject_loose", _reject):
                with self.assertRaises(ca_pin.CaPinError):
                    ca_pin._write_converted_pem(os.path.join(folder, "x.cer"), "PEM")
            added = [p for p in ca_pin._converted_pems if p not in before]
            self.assertEqual(len(added), 1)
            ca_pin.release_converted_cas()
            self.assertFalse(os.path.exists(added[0]))
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_port_in_hints(self) -> None:
        import importlib

        import config
        from core import errors

        with mock.patch.object(config, "APPGATE_ADMIN_PORT", 9443):
            importlib.reload(errors)
            try:
                self.assertIn("9443", errors.CODES["E02"][1])
            finally:
                pass
        importlib.reload(errors)

    def test_menu4_non_object_file_warns(self) -> None:
        from core.inventory import STATUS_OK, Target
        from tools import cz_password as cz

        box = Target(appliance_id="a1", hostname="a1", collective=1)
        box.status = STATUS_OK
        err = io.StringIO()
        with mock.patch.object(cz, "read_credentials_text", lambda p: "[1, 2]"), mock.patch("sys.stderr", err):
            cz._save_passwords({}, [{"index": "1", "fqdn": "a.example"}], [box], [box])
        self.assertIn("not an object", err.getvalue())
        self.assertIn("NEW password", err.getvalue())

    def test_ntp_key_type_reasks(self) -> None:
        from tools.credentials import pages_ntp

        answers = iter(["ntp.example", "SHA512", "1", "7"])
        asked = []

        def _ask(prompt):
            asked.append(prompt)
            return next(answers)

        page = pages_ntp.NtpPages()
        with mock.patch.object(pages_ntp, "_ask", _ask), \
                mock.patch.object(pages_ntp, "getpass", lambda p="": "k" * 40), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            try:
                row = page._ntp_form({})
            except StopIteration:
                row = None
        self.assertEqual(sum("Key type" in p for p in asked), 2)
        if row is not None:
            self.assertTrue(row.get("keyType"))

    def test_non_object_collective_halts(self) -> None:
        from core.prompts import parse_collectives as _parse_collectives
        from core.utils import HaltError

        with mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(HaltError):
                _parse_collectives({"collectives": [{"fqdn": "a.example"}, "b.example", {"fqdn": "c.example"}]})

    def test_last_keyed_server_removed_is_a_drop(self) -> None:
        from tools.ntp import _ntp_changes

        current = [{"hostname": "192.0.2.99", "keyType": "SHA256", "keyNo": "99", "has_key": False},
                   {"hostname": "a.example", "keyType": "", "keyNo": "", "has_key": False}]
        _lines, drops = _ntp_changes(current, [{"hostname": "a.example"}], True)
        self.assertEqual(drops, ["192.0.2.99"])
        keep = [{"hostname": "b.example", "keyType": "SHA512", "keyNo": 5, "key": "k"}]
        _lines, drops = _ntp_changes(current, keep, True)
        self.assertEqual(drops, [])

    def test_q_cancels_visible_prompt(self) -> None:
        from core import utils

        with mock.patch("builtins.input", lambda p="": "q"), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(SystemExit):
                utils.prompt_until_valid({}, "agip", "Appliance FQDN or IP to walk")


class SessionSecretReplyTests(unittest.TestCase):
    """Per-thread CNSA session, non-text secrets refused, unexpected appliance replies are errors."""

    def test_cnsa_session_per_thread(self) -> None:
        import threading

        from api import tls

        seen = []
        with mock.patch.object(tls, "cnsa_strict", lambda: True):
            main_a = tls._http_inner()
            main_b = tls._http_inner()
            worker = threading.Thread(target=lambda: seen.append(tls._http_inner()))
            worker.start()
            worker.join()
        self.assertIs(main_a, main_b)
        self.assertIsNot(seen[0], main_a)

    def test_top_level_list_secret_refused(self) -> None:
        from core import utils

        folder = tempfile.mkdtemp()
        try:
            path = os.path.join(folder, "credentials.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"ssh_password": ["a", "b"], "collectives": [{"fqdn": "a.example"}]}, fh)
            err = io.StringIO()
            with mock.patch.object(utils, "_require_private_credentials", lambda p: None), \
                    mock.patch("sys.stderr", err), mock.patch("sys.stdout", io.StringIO()):
                with self.assertRaises(utils.HaltError):
                    utils.load_credentials(path)
            self.assertIn("ssh_password is a list", err.getvalue())
            self.assertNotIn('"a"', err.getvalue())
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_prompt_refuses_non_text(self) -> None:
        from core import utils

        with mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(utils.HaltError):
                utils.prompt_until_valid({"api_password": ["x"]}, "api_password", "API password", sensitive=True)

    def test_legacy_admin_password(self) -> None:
        from core.prompts import _row_from_item
        from core.utils import HaltError

        self.assertEqual(_row_from_item({"fqdn": "a.example", "admin_password": ["x"]})["api_password"], "")
        with mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(HaltError):
                _row_from_item({"fqdn": "a.example", "admin_password": True})

    def test_unexpected_reply_is_error(self) -> None:
        from api.appgate import AppGateClient

        client = AppGateClient.__new__(AppGateClient)
        client.base_url, client.headers = "https://ctrl.example:8443/admin", {}
        reply = mock.MagicMock(status_code=200)
        reply.json.return_value = {"message": "oops"}
        reply.raise_for_status.return_value = None
        http = mock.MagicMock()
        http.get.return_value = reply
        with mock.patch("api.appgate._http", lambda: http), mock.patch.object(client, "_verify", lambda: True, create=True):
            with self.assertRaises(RuntimeError) as cm:
                client._paged_get("/appliances")
        self.assertIn("unexpected reply", str(cm.exception))


class FifthEasyBatchTests(unittest.TestCase):
    """Backup failure stops the PUT, menu 6 detail and Replace already-set, SnmpSoft skipped, CA cleanup offer."""

    def test_snapshot_failure_raises(self) -> None:
        from core import reports

        with mock.patch.object(reports, "_replaced_run_dir", tempfile.gettempdir()), \
                mock.patch.object(reports, "_write_private", side_effect=OSError("disk full")), \
                mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(RuntimeError) as cm:
                reports.write_replaced_snapshot("ntp", "box", {"ntp": {}}, only=("ntp",))
        self.assertIn("nothing was changed", str(cm.exception))

    def test_rollback_marks_old_detail(self) -> None:
        from core.inventory import STATUS_OK, Target
        from core.run import rollback_prior

        box = Target(appliance_id="a1", hostname="a1", collective=1)
        box.status, box.detail = STATUS_OK, "SSH 2 (replaced)"
        with mock.patch("sys.stderr", io.StringIO()):
            rollback_prior([(box, mock.MagicMock())])
        self.assertTrue(box.detail.startswith("rolled back"))

    def _replace_preview(self, slot: dict) -> str:
        from core.inventory import Target
        from tools import allowed_sources as al

        box = Target(appliance_id="a1", hostname="a1", collective=1)
        rows = [{"address": "0.0.0.0", "netmask": 0}, {"address": "::", "netmask": 0}]
        client = mock.MagicMock()
        client.peek_allow_slots.return_value = {"sshServer": slot}
        with mock.patch.object(al, "_plan_all", lambda sel, cols: {al._plan_key(box): {"sshServer": rows}}), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            al._preview([box], {1: client}, [], {}, overwrite=True)
        return box.status

    def test_replace_already_set(self) -> None:
        from core.inventory import STATUS_PREVIEW, STATUS_UNCHANGED
        from tools import allowed_sources as al

        keys = {al._source_key({"address": "0.0.0.0", "netmask": 0}), al._source_key({"address": "::", "netmask": 0})}
        self.assertEqual(self._replace_preview({"keys": set(keys), "empty": False, "rows": 2}), STATUS_UNCHANGED)
        # A third, unreadable row on the box: Replace would drop it, so it is a change.
        self.assertEqual(self._replace_preview({"keys": set(keys), "empty": False, "rows": 3}), STATUS_PREVIEW)

    def test_snmpsoft_not_returned(self) -> None:
        from core import snmp_validate as sv

        def _run(cmd, **kw):
            text = "SnmpSoft SnmpWalk v1" if cmd[0] == "snmpwalk" else ""
            return mock.MagicMock(stdout=text, stderr="")

        v = sv.SNMPValidator()
        err = io.StringIO()
        with mock.patch.object(sv.shutil, "which", lambda c: c if c == "snmpwalk" else None), \
                mock.patch.object(sv.subprocess, "run", _run), \
                mock.patch.object(sv, "_BACKENDS_ANNOUNCED", set()), mock.patch("sys.stderr", err):
            backend, exe = v._detect_snmpwalk()
        self.assertNotEqual(backend, "snmpsoft")
        self.assertIn("SnmpSoft", err.getvalue())

    def test_ca_cleanup_offer(self) -> None:
        from tools import credentials_editor as ce

        folder = tempfile.mkdtemp()
        try:
            gone = os.path.join(folder, "AppGate_SDP_old.example_CA.cer")
            keep = os.path.join(folder, "AppGate_SDP_kept.example_CA.cer")
            for path in (gone, keep):
                open(path, "w").close()
            ed = ce.CredentialsEditor.__new__(ce.CredentialsEditor)
            ed.original = {"collectives": [{"fqdn": "old.example"}, {"fqdn": "kept.example"}]}
            ed.doc = {"collectives": [{"fqdn": "kept.example"}]}

            def _cands(host):
                return [os.path.join(folder, f"AppGate_SDP_{host}_CA.cer")]

            with mock.patch("core.ca_pin.ca_candidates", _cands), \
                    mock.patch.object(ce, "prompt_yes", lambda p: True), mock.patch("sys.stdout", io.StringIO()):
                ed._offer_ca_cleanup()
            self.assertFalse(os.path.exists(gone))
            self.assertTrue(os.path.exists(keep))
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class SharedCredentialsWriterTests(unittest.TestCase):
    """Menu C and menu 4 write credentials.json through the one writer in core/credfile.py."""

    def test_both_use_core_writer(self) -> None:
        import core.credfile as credfile
        from tools import credentials_editor as ce

        self.assertIs(ce.backup_file, credfile.backup_file)
        self.assertIs(ce.write_document, credfile.write_document)
        with open(os.path.join(ROOT, "app", "tools", "cz_password.py"), encoding="utf-8") as fh:
            source = fh.read()
        self.assertNotIn("tools.credentials", source)
        self.assertIn("core.credfile", source)

    def test_backup_folder_default(self) -> None:
        import core.credfile as credfile

        folder = tempfile.mkdtemp()
        try:
            src = os.path.join(folder, "credentials.json")
            with open(src, "w", encoding="utf-8") as fh:
                fh.write("{}")
            backups = os.path.join(folder, "backups")
            with mock.patch.object(credfile, "BACKUP_FOLDER", backups):
                dest = credfile.backup_file(src)
            self.assertEqual(os.path.dirname(dest), backups)
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class SshCommandErrorTests(unittest.TestCase):
    """A stalled or failed SSH command raises; it is never read as output."""

    def _client(self, *, read_exc=None, status=0, out=b"ok"):
        stdout = mock.MagicMock()
        stdout.read.side_effect = read_exc if read_exc else [out]
        stdout.channel.status_event.wait.return_value = True
        stdout.channel.recv_exit_status.return_value = status
        stderr = mock.MagicMock()
        stderr.read.return_value = b"[sudo] password for cz: \nboom"
        client = mock.MagicMock()
        client.exec_command.return_value = (mock.MagicMock(), stdout, stderr)
        return client

    def test_timeout_raises(self) -> None:
        import socket

        import ssh.client as sc

        session = sc.SSHSession("cz", "pw")
        with self.assertRaises(sc.SshCommandTimeout) as cm:
            session._run(self._client(read_exc=socket.timeout()), "sudo -S systemctl restart x", sudo=True)
        self.assertIn("did not finish", str(cm.exception))
        self.assertNotIn("pw", str(cm.exception).replace("pw:", ""))
        self.assertNotIsInstance(cm.exception, OSError)

    def test_exit_codes(self) -> None:
        import ssh.client as sc

        session = sc.SSHSession("cz", "pw")
        with self.assertRaises(sc.SshCommandError) as cm:
            session._run(self._client(status=5), "sudo -S systemctl restart x")
        self.assertIn("exit 5", str(cm.exception))
        self.assertNotIn("[sudo]", str(cm.exception))
        self.assertEqual(session._run(self._client(status=1), "x"), "ok")
        self.assertEqual(session._run(self._client(status=5), "x", check=False), "ok")

    def test_step_error_not_retried_on_next_address(self) -> None:
        import ssh.client as sc

        tried = []
        session = sc.SSHSession("cz", "pw")

        def _try(addr, fn, fresh=False):
            tried.append(addr)
            return fn(object())

        def _step(client):
            raise sc.SshCommandTimeout("SSH command did not finish within 8 s (x)")

        with mock.patch.object(sc, "_resolved_addrs", lambda a: [a]), \
                mock.patch.object(sc, "_login_allowed", lambda a, p: True), \
                mock.patch.object(session, "_with_ssh", _try), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(sc.SshCommandTimeout):
                session._with_ssh_endpoints(["192.0.2.1", "192.0.2.2"], _step)
        self.assertEqual(tried, ["192.0.2.1"])


class SnmpdPurgeRecoveryTests(unittest.TestCase):
    """The purge never leaves snmpd stopped, and puts the rows back when it cannot finish."""

    def _engine(self):
        from ssh.engine import SNMPEngineFetcher

        eng = SNMPEngineFetcher.__new__(SNMPEngineFetcher)
        eng.ssh_user, eng.ssh_password = "cz", "pw"
        eng._log = lambda *a, **k: None
        eng._tag = lambda *a, **k: "box"
        return eng

    def test_stop_timeout_restarts(self) -> None:
        import ssh.engine as se
        from ssh.client import SshCommandTimeout

        eng = self._engine()
        started = []

        def _sudo(client, cmd, check=True):
            if "is-active" in cmd:
                raise SshCommandTimeout("SSH command did not finish within 8 s (systemctl is-active)")
            return ""

        with mock.patch.object(eng, "_sudo", _sudo), mock.patch.object(se.time, "sleep", lambda s: None), \
                mock.patch.object(eng, "_start_snmpd", lambda c: started.append(1) or True), \
                mock.patch("sys.stderr", io.StringIO()):
            self.assertFalse(eng._stop_snmpd(object()))
        self.assertEqual(started, [1])

    def _purge(self, sudo, start_ok=True):
        import ssh.engine as se

        eng = self._engine()
        restored = []
        with mock.patch.object(eng, "_with_ssh_endpoints", lambda host, fn, error="": fn(object())), \
                mock.patch.object(eng, "_sudo", sudo), \
                mock.patch.object(eng, "_stop_snmpd", lambda c: True), \
                mock.patch.object(eng, "_start_snmpd", lambda c: start_ok), \
                mock.patch.object(eng, "_restore_usm_rows", lambda *a, **k: restored.append(1) or True), \
                mock.patch.object(se.time, "sleep", lambda s: None), \
                mock.patch("sys.stderr", io.StringIO()):
            try:
                eng.purge_persistent_users("box", [("SW", "")])
                error = None
            except Exception as exc:  # noqa: BLE001
                error = exc
        return restored, error

    def test_failed_start_after_delete_restores(self) -> None:
        restored, error = self._purge(lambda c, cmd, check=True: "", start_ok=False)
        self.assertEqual(restored, [1])
        self.assertIsNotNone(error)

    def test_stall_after_delete_restores_and_reports(self) -> None:
        from ssh.client import SshCommandTimeout

        def _sudo(client, cmd, check=True):
            # The leftover check after the delete reads both persistent files in one grep.
            if cmd.startswith("grep -h") and cmd.count("snmpd.conf") == 2:
                raise SshCommandTimeout("SSH command did not finish within 8 s (grep)")
            return ""

        restored, error = self._purge(_sudo)
        self.assertEqual(restored, [1])
        self.assertIsInstance(error, SshCommandTimeout)


class UnhardenScriptTests(unittest.TestCase):
    """Unharden opens SSHBRUTE in one iptables-restore commit and stops when cz-config nopasswd fails."""

    def _script(self) -> str:
        from ssh.acas import AcasPrep

        return AcasPrep("cz", "pw")._unharden_script()

    def test_atomic_open(self) -> None:
        text = self._script()
        self.assertIn('restore="${bin}-restore"', text)
        self.assertIn('echo "*filter"', text)
        self.assertIn("COMMIT", text)
        self.assertNotIn('-w -F SSHBRUTE\n', text)
        self.assertIn("STEP_IPTABLES_FAIL \"$bin\" verify", text)

    def test_nopasswd_failure_exits(self) -> None:
        text = self._script()
        tail = text.split("echo STEP_CZCONFIG_NOPASSWD_FAIL", 1)[1]
        self.assertTrue(tail.lstrip().startswith("exit 1"))

    def test_bash_syntax(self) -> None:
        import subprocess

        bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash not available")
        result = subprocess.run([bash, "-n"], input=self._script(), capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


class SixthBatchTests(unittest.TestCase):
    """Menu U staging, one DNS lookup, shared allow-source key, bad slots, Replace removals, missing CA file."""

    def test_menu_u_stages_then_swaps(self) -> None:
        from core import vendor

        folder = tempfile.mkdtemp()
        try:
            site = os.path.join(folder, "site")
            os.makedirs(site)
            open(os.path.join(site, "old.txt"), "w").close()

            def _pip(extra, timeout, target=""):
                open(os.path.join(target, "new.txt"), "w").close()

            # No wheels to add: this test is about the staging and swap, not the unpack.
            with mock.patch.object(vendor, "VENDOR_SITE", site), \
                    mock.patch.object(vendor, "VENDOR_STAGING", site + ".new"), \
                    mock.patch.object(vendor, "VENDOR_WHEELS", os.path.join(folder, "no-wheels")), \
                    mock.patch.object(vendor, "_pip_pinned", _pip), mock.patch("sys.stderr", io.StringIO()):
                staged = vendor.upgrade_vendor_packages()
                self.assertTrue(os.path.isfile(os.path.join(site, "old.txt")))
                self.assertTrue(os.path.isfile(os.path.join(staged, vendor._STAGING_DONE)))
                vendor._swap_staged_site()
            self.assertTrue(os.path.isfile(os.path.join(site, "new.txt")))
            self.assertFalse(os.path.exists(os.path.join(site, "old.txt")))
            self.assertFalse(os.path.exists(site + ".new"))
            self.assertFalse(os.path.exists(os.path.join(site, vendor._STAGING_DONE)))
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_menu_u_failed_pip_leaves_site(self) -> None:
        from core import vendor

        folder = tempfile.mkdtemp()
        try:
            site = os.path.join(folder, "site")
            os.makedirs(site)

            def _pip(extra, timeout, target=""):
                raise RuntimeError("pip failed")

            with mock.patch.object(vendor, "VENDOR_SITE", site), \
                    mock.patch.object(vendor, "VENDOR_STAGING", site + ".new"), \
                    mock.patch.object(vendor, "_pip_pinned", _pip), mock.patch("sys.stderr", io.StringIO()):
                with self.assertRaises(RuntimeError):
                    vendor.upgrade_vendor_packages()
                vendor._swap_staged_site()
            self.assertTrue(os.path.isdir(site))
            self.assertFalse(os.path.exists(site + ".new"))
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_dns_lookup_cached(self) -> None:
        import ssh.client as sc

        calls = []

        def _resolve(name, *a, **k):
            calls.append(name)
            return [(2, 1, 6, "", ("192.0.2.7", 22))]

        import core.utils as cu

        with mock.patch.object(cu, "resolve_with_timeout", _resolve), mock.patch.object(cu, "_DNS_CACHE", {}):
            self.assertEqual(sc._resolved_addrs("box.example"), ["192.0.2.7"])
            self.assertEqual(sc._resolved_list("box.example"), ["192.0.2.7"])
            self.assertTrue(sc._host_resolves("box.example"))
        self.assertEqual(calls, ["box.example"])

    def test_allow_key_shared(self) -> None:
        from api.allow_sources import AllowSourcesMixin
        from tools import allowed_sources as al

        row = {"address": "2001:DB8::1", "netmask": 128}
        self.assertEqual(al._source_key(row), AllowSourcesMixin._allow_source_key(row))
        self.assertEqual(al._source_key(row)[0], "2001:db8::1")

    def test_bad_slot_fails_box(self) -> None:
        from core.inventory import STATUS_FAILED, Target
        from tools import allowed_sources as al

        box = Target(appliance_id="a1", hostname="a1", collective=1)
        box.functions = ["gateway"]
        col = {"allowed_sources": {"all": {"shh": [{"address": "192.0.2.0", "netmask": 24}]}}}
        with mock.patch.object(al, "collective_for_target", lambda t, c: col), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(al._plan_one(box, [col]), {})
        self.assertEqual(box.status, STATUS_FAILED)
        self.assertIn("shh", box.detail)

    def test_replace_plan_shows_removed(self) -> None:
        from tools import allowed_sources as al

        out = io.StringIO()
        current = {"sshServer": {al._source_key({"address": "192.0.2.10", "netmask": 32}),
                                 al._source_key({"address": "0.0.0.0", "netmask": 0})}}
        rows = [{"address": "0.0.0.0", "netmask": 0}, {"address": "192.0.2.20", "netmask": 32}]
        with mock.patch("sys.stdout", out):
            al._print_plan("1.a1", "replace", {"sshServer": rows}, current=current)
        text = out.getvalue()
        self.assertIn("- 192.0.2.10/32", text)
        self.assertIn("+ 192.0.2.20/32", text)
        self.assertIn("= 0.0.0.0/0", text)

    def test_missing_ca_is_one_e06(self) -> None:
        from api.appgate import AppGateClient
        from core.ca_pin import CaPinError

        client = AppGateClient("ctrl.example", fallback_ip="192.0.2.50")

        def _missing(host):
            raise CaPinError(f"No CA file for {host}. Copy the AppGate .cer to x.")

        with mock.patch("api.appgate.require_ca_file", _missing), \
                mock.patch("api.appgate.insecure_api_enabled", lambda: False), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(CaPinError) as cm:
                client.login("u", "p")
        text = str(cm.exception)
        self.assertIn("ctrl.example or 192.0.2.50", text)
        self.assertIn("no password was sent", text)
        self.assertNotIn("Could not reach", text)


class SeventhBatchTests(unittest.TestCase):
    """CA advice in menu C, fast dead-Controller path, plain login reasons, unresolvable walk name, pin check."""

    def test_missing_ca_note(self) -> None:
        from tools.credentials.pages_collectives import CollectivePages

        folder = tempfile.mkdtemp()
        try:
            def _cands(host):
                return [os.path.join(folder, f"AppGate_SDP_{host}_CA.cer")]

            with mock.patch("core.ca_pin.ca_candidates", _cands):
                note = CollectivePages.missing_ca_note({"fqdn": "ctrl.example", "agip": "192.0.2.50"})
                self.assertIn("No CA file yet for ctrl.example", note)
                open(os.path.join(folder, "AppGate_SDP_192.0.2.50_CA.cer"), "w").close()
                self.assertEqual(CollectivePages.missing_ca_note({"fqdn": "ctrl.example", "agip": "192.0.2.50"}), "")
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_dead_address_costs_one_wait(self) -> None:
        import requests

        from api import appgate

        client = appgate.AppGateClient("ctrl.example", fallback_ip="192.0.2.50")
        http = mock.MagicMock()
        http.get.side_effect = requests.exceptions.ConnectTimeout("Connection to 192.0.2.50 timed out")
        http.post.side_effect = AssertionError("login must not be tried on a dead address")
        err = io.StringIO()
        with mock.patch("api.appgate._http", lambda: http), \
                mock.patch("api.appgate.insecure_api_enabled", lambda: True), \
                mock.patch.object(appgate, "_PEER_VERSION_SEEN", {}), \
                mock.patch("sys.stderr", err), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(RuntimeError) as cm:
                client.login("u", "p")
        self.assertEqual(http.get.call_count, 2)  # one version probe per address, nothing else
        text = str(cm.exception)
        self.assertIn("no answer on port", text)
        self.assertNotIn("HTTPSConnectionPool", text)
        self.assertIn("trying 192.0.2.50", err.getvalue())
        self.assertNotIn("trying fallback", err.getvalue())

    def test_refused_login_is_one_line(self) -> None:
        from api.appgate import AppGateClient

        client = AppGateClient("ctrl.example")
        reply = mock.MagicMock(status_code=401, text="")
        reply.json.return_value = {"id": "unauthorized", "message": "Invalid username or password"}
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            with self.assertRaises(RuntimeError) as cm:
                client._handle_login_error(reply, "AGAPI", "local")
        self.assertIn("API login refused (HTTP 401)", str(cm.exception))
        self.assertIn("user name or password is wrong", str(cm.exception))
        self.assertNotIn("providerName", err.getvalue())

    def test_unresolvable_walk_name_skipped(self) -> None:
        from core import snmp_validate as sv

        calls = []
        v = sv.SNMPValidator()

        def _walk(ip, *a, **k):
            calls.append(ip)
            return True

        with mock.patch.object(v, "_cached_detect", lambda: ("pysnmp", None)), \
                mock.patch.object(sv, "lookup_addresses", lambda name, timeout: None), \
                mock.patch.object(v, "_validate_snmp_walk_pysnmp", _walk), \
                mock.patch("sys.stderr", io.StringIO()):
            ok = v.validate_snmp_walk(["dead.example", "192.0.2.5"], "SW", "a" * 16, "p" * 16)
        self.assertTrue(ok)
        self.assertEqual(calls, ["192.0.2.5"])

    def test_pin_mismatches(self) -> None:
        from core import vendor

        folder = tempfile.mkdtemp()
        try:
            req = os.path.join(folder, "requirements.txt")
            with open(req, "w", encoding="utf-8") as fh:
                fh.write("# pins\nrequests==0.0.1 \\\n    --hash=sha256:aa\n")
            with mock.patch.object(vendor, "VENDOR_REQUIREMENTS", req):
                diffs = vendor.pin_mismatches()
            self.assertEqual(len(diffs), 1)
            self.assertIn("requests loaded", diffs[0])
            self.assertIn("pinned 0.0.1", diffs[0])
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class EighthBatchTests(unittest.TestCase):
    """Cached-version dead Controller, report pruning, held background lines, control characters, wrong-type values, menu 3 verdicts."""

    def test_cached_version_dead_controller_one_wait(self) -> None:
        import requests

        from api import appgate

        client = appgate.AppGateClient("ctrl.example")
        http = mock.MagicMock()
        http.get.side_effect = requests.exceptions.ConnectTimeout("timed out")
        http.post.side_effect = AssertionError("login must not be tried")
        with mock.patch("api.appgate._http", lambda: http), \
                mock.patch("api.appgate.insecure_api_enabled", lambda: True), \
                mock.patch.object(appgate, "_PEER_VERSION_SEEN", {"ctrl.example": "24"}), \
                mock.patch.object(appgate, "_PROVIDERS_SEEN", {}), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(RuntimeError) as cm:
                client.login("u", "p")
        self.assertEqual(http.get.call_count, 1)
        self.assertIn("no answer on port", str(cm.exception))

    def test_report_pruning(self) -> None:
        from core import reports

        folder = tempfile.mkdtemp()
        try:
            for i in range(5):
                open(os.path.join(folder, f"ntp-2026120{i}T000000_000001Z.json"), "w").close()
            open(os.path.join(folder, "ntp-extra-20261201T000000_000001Z.json"), "w").close()
            open(os.path.join(folder, "notes.txt"), "w").close()
            with mock.patch.object(reports, "REPORT_KEEP", 2):
                reports._prune_reports(folder, "ntp")
            left = sorted(os.listdir(folder))
            self.assertEqual(left, ["notes.txt", "ntp-20261203T000000_000001Z.json",
                                    "ntp-20261204T000000_000001Z.json", "ntp-extra-20261201T000000_000001Z.json"])
            with mock.patch.object(reports, "REPORT_KEEP", 0):
                reports._prune_reports(folder, "ntp")
            self.assertEqual(len(os.listdir(folder)), 4)
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_replaced_folders_pruned(self) -> None:
        from core import reports

        folder = tempfile.mkdtemp()
        try:
            names = [f"2026120{i}T000000_000001Z" for i in range(4)]
            for n in names:
                os.makedirs(os.path.join(folder, n))
            with mock.patch.object(reports, "REPORT_KEEP", 2):
                reports._prune_replaced(folder, keep_name=names[-1])
            self.assertEqual(sorted(os.listdir(folder)), names[2:])
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_background_lines_held_then_drained(self) -> None:
        from concurrent.futures import Future

        from core import batch
        from core.inventory import Target

        box = Target(appliance_id="a1", hostname="a1", collective=1)
        buf = batch._BoxBuffer()
        buf.append(("err", "      late line\n"))
        fut = Future()
        with mock.patch.object(batch, "_BACKGROUND", [(box, fut, buf)]):
            self.assertEqual([t for t, _f in batch.take_background()], [box])
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(batch.drain_background_output(out, err), [])
            fut.set_result(None)
            self.assertEqual(batch.drain_background_output(out, err), [box.label()])
            self.assertIn("Background box finished", err.getvalue())
            self.assertIn("late line", err.getvalue())
            self.assertEqual(batch.take_background(), [])

    def test_control_characters_one_rule(self) -> None:
        from core.checks import has_control_chars
        from tools.credentials.rules import _has_control

        for text in ("a\nb", "a\x7fb", "a\x85b", "a\u200Fb"):
            self.assertTrue(has_control_chars(text), repr(text))
            self.assertTrue(_has_control(text), repr(text))
        self.assertFalse(has_control_chars("plain-text_ok.1"))

    def test_wrong_type_value_kept_or_cleared(self) -> None:
        from tools import credentials_editor as ce

        ed = ce.CredentialsEditor.__new__(ce.CredentialsEditor)
        bucket = {"ntp_servers": {"hostname": "x"}}
        with mock.patch.object(ce, "_ask", lambda p: ""), mock.patch("sys.stderr", io.StringIO()):
            self.assertTrue(ed._guard_wrong_type(bucket, "ntp_servers"))
        self.assertIn("ntp_servers", bucket)
        with mock.patch.object(ce, "_ask", lambda p: "c"), mock.patch("sys.stderr", io.StringIO()), \
                mock.patch("sys.stdout", io.StringIO()):
            self.assertTrue(ed._guard_wrong_type(bucket, "ntp_servers"))
        self.assertNotIn("ntp_servers", bucket)
        self.assertFalse(ed._guard_wrong_type({"ntp_servers": []}, "ntp_servers"))

    def test_menu3_verdicts(self) -> None:
        from tools.acas import _verdict

        rerun = "STEP_SUDOERS_DROPIN_ALREADY\nSTEP_CZCONFIG_NOPASSWD_ALREADY\nSTEP_SUDOERS_ALREADY\n" \
                "STEP_SCAP_DIR_ALREADY /home/x\nSTEP_BANNER_ALREADY f\nSTEP_IPTABLES_SAVED_KEPT iptables\n" \
                "STEP_IPTABLES_ALREADY iptables\nSTEP_UNHARDEN_DONE\n"
        self.assertEqual(_verdict("unharden", rerun), "already unhardened; nothing changed; saved firewall rules kept")
        banner_only = rerun.replace("STEP_BANNER_ALREADY f", "STEP_BANNER_OK f")
        self.assertEqual(_verdict("unharden", banner_only), "unhardened for the ACAS scan: banner TTY skip added")
        harden = "STEP_DROPIN_REMOVED\nSTEP_IPTABLES_RESTORED iptables\nSTEP_HARDEN_DONE\n"
        self.assertEqual(_verdict("harden", harden), "hardened again: sudo drop-in removed, SSHBRUTE rules restored")
        nothing = "STEP_CZCONFIG_NOPASSWD_ALREADY\nSTEP_BANNER_ALREADY f\nSTEP_SCAP_DIR_ALREADY\n" \
                  "STEP_CZCONFIGD_RESTART_SKIP\nSTEP_HARDEN_DONE\n"
        self.assertEqual(_verdict("harden", nothing), "already hardened; nothing to restore")

    def test_harden_and_unharden_scripts_parse(self) -> None:
        import subprocess

        from ssh.acas import AcasPrep

        bash = shutil.which("bash")
        if not bash:
            self.skipTest("bash not available")
        prep = AcasPrep("cz", "pw")
        for script in (prep._unharden_script(), prep._harden_script()):
            result = subprocess.run([bash, "-n"], input=script, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
        text = prep._unharden_script()
        for marker in ("STEP_SUDOERS_DROPIN_ALREADY", "STEP_CZCONFIG_NOPASSWD_ALREADY", "STEP_SUDOERS_ALREADY",
                       "STEP_SCAP_DIR_ALREADY", "STEP_IPTABLES_ALREADY"):
            self.assertIn(marker, text)


class NinthBatchTests(unittest.TestCase):
    """Parallel Controller logins, raced first addresses, session SSHBRUTE counts, reusable preview GET."""

    def test_logins_run_in_parallel(self) -> None:
        import threading
        import time as _time

        from core import run

        started = []
        lock = threading.Lock()

        class _Client:
            def __init__(self, fqdn, fallback_ip=""):
                self.fqdn = fqdn

            def login(self, user, password):
                with lock:
                    started.append(_time.monotonic())
                _time.sleep(0.3)

        cols = [{"index": str(i), "fqdn": f"c{i}.example", "api_username": "u", "api_password": "p"} for i in (1, 2, 3)]
        t0 = _time.monotonic()
        with mock.patch.object(run, "AppGateClient", _Client), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            clients = run.login_collectives(cols)
        self.assertEqual(sorted(clients), [1, 2, 3])
        self.assertLess(_time.monotonic() - t0, 0.8)

    def test_login_job_label_has_no_secret(self) -> None:
        from core.run import _LoginJob

        job = _LoginJob({"index": "2", "fqdn": "c2.example", "api_password": "S3cret"})
        self.assertEqual(job.label(), "[2] c2.example")
        self.assertNotIn("S3cret", repr(job.label()))

    def test_race_prefers_first_and_skips_slow_one(self) -> None:
        import time as _time

        from ssh import prime

        def _fast(host, *a, **k):
            return ("KEY-" + host, "", "")

        with mock.patch.object(prime, "_read_remote_host_key", _fast):
            res = prime._race_first_two(["name.example", "192.0.2.5"])
        self.assertEqual(list(res), ["name.example"])

        def _slow_first(host, *a, **k):
            if host == "name.example":
                _time.sleep(2)
                return (None, "", "timed out")
            return ("KEY-ip", "", "")

        with mock.patch.object(prime, "_read_remote_host_key", _slow_first), \
                mock.patch.object(prime, "SSH_PROBE_HEAD_START", 0.1):
            t0 = _time.monotonic()
            res = prime._race_first_two(["name.example", "192.0.2.5"])
        self.assertLess(_time.monotonic() - t0, 1.5)
        self.assertEqual(res["192.0.2.5"][0], "KEY-ip")
        self.assertIsNone(res["name.example"][0])
        self.assertIn("slower than", res["name.example"][2])

    def test_session_connection_counts(self) -> None:
        import ssh.client as sc
        from core.inventory import Target

        box = Target(appliance_id="a1", hostname="a1", collective=1)
        box.ssh_fqdn, box.ssh_ip = "a1.example", "192.0.2.9"
        # Fixed threshold, so the test does not move with the config default.
        with mock.patch.object(sc, "_CONN_TIMES", {}), mock.patch.object(sc, "_CONN_COUNTS", {}), \
                mock.patch.object(sc, "SSHBRUTE_WARN_AT", 4):
            self.assertEqual(sc.sshbrute_hint(box), "")
            for _ in range(5):
                sc._count_conn("a1.example", "login")
            self.assertEqual(sc.recent_connections(box), 5)
            self.assertIn("SSHBRUTE from this computer", sc.sshbrute_hint(box))
            self.assertGreater(sc.seconds_until_quiet(box), 0)
            sc._debug_conn_report()  # per-run counts clear; session times stay
            self.assertEqual(sc.recent_connections(box), 5)

    def test_preview_get_reused_once_when_enabled(self) -> None:
        from api import appgate

        client = appgate.AppGateClient("ctrl.example")
        client._verify = lambda: True  # no CA file in a unit test; nothing is contacted
        reply = mock.MagicMock(status_code=200, headers={"ETag": '"v1"'})
        reply.json.return_value = {"id": "a1", "version": 1}
        http = mock.MagicMock()
        http.get.return_value = reply
        with mock.patch("api.appgate._http", lambda: http), mock.patch.object(appgate, "APPLIANCE_GET_REUSE_SEC", 60):
            client._get_appliance("a1")
            client._get_appliance("a1")
            self.assertEqual(http.get.call_count, 1)
            client._get_appliance("a1")
            self.assertEqual(http.get.call_count, 2)
            client._get_appliance("a1", fresh=True)
            self.assertEqual(http.get.call_count, 3)
        with mock.patch("api.appgate._http", lambda: http), mock.patch.object(appgate, "APPLIANCE_GET_REUSE_SEC", 0):
            client._get_appliance("a1")
            client._get_appliance("a1")
        self.assertEqual(http.get.call_count, 5)


class TenthBatchTests(unittest.TestCase):
    """y/N re-asks, empty allowed-sources map inherits, plain unreachable message, connection times survive a restart."""

    def test_yes_no_reasks_on_typo(self) -> None:
        from core import utils

        answers = iter(["s", "maybe", "y"])
        err = io.StringIO()
        with mock.patch("builtins.input", lambda p="": next(answers)), mock.patch("sys.stderr", err):
            self.assertTrue(utils.prompt_yes("Delete? [y/N]: "))
        self.assertEqual(err.getvalue().count("Answer y or n."), 2)
        with mock.patch("builtins.input", lambda p="": ""):
            self.assertFalse(utils.prompt_yes("? [y/N]: "))
            self.assertTrue(utils.prompt_yes("? [Y/n]: ", default_yes=True))
        with mock.patch("builtins.input", lambda p="": "no"):
            self.assertFalse(utils.prompt_yes("? [y/N]: "))
        with mock.patch("builtins.input", lambda p="": "\x18"), mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(KeyboardInterrupt):
                utils.prompt_yes("? [y/N]: ")

    def test_empty_allowed_sources_inherits(self) -> None:
        from core.prompts import resolve_allowed_sources

        top = {"all": {"ssh": [{"address": "0.0.0.0", "netmask": 0}]}}
        self.assertEqual(resolve_allowed_sources({"allowed_sources": {"all": {"ssh": []}}}, {"allowed_sources": top}), top)
        own = {"all": {"ssh": [{"address": "192.0.2.10", "netmask": 32}]}}
        self.assertEqual(resolve_allowed_sources({"allowed_sources": own}, {"allowed_sources": top}), own)

    def test_menu_c_delete_prunes_empty_slot(self) -> None:
        from tools import credentials_editor as ce

        ed = ce.CredentialsEditor.__new__(ce.CredentialsEditor)
        src = {"all": {"ssh": [{"address": "192.0.2.10", "netmask": 32}]}}
        answers = iter(["d", "1", "y", "b"])
        with mock.patch("tools.credentials.pages_allow._pick", lambda p, keys: next(answers)), \
                mock.patch.object(ed, "_row_number", lambda n: int(next(answers))), \
                mock.patch("tools.credentials.pages_allow.prompt_yes", lambda p: next(answers) == "y"), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            ed.allow_rows_page(src, "all", "ssh", "Collective 1", collective=True)
        self.assertEqual(src, {})

    def test_unreachable_message_names_each_address_once(self) -> None:
        import requests

        from api import appgate

        client = appgate.AppGateClient("ctrl.example", fallback_ip="192.0.2.50")
        http = mock.MagicMock()
        http.get.side_effect = requests.exceptions.ConnectTimeout("timed out")
        with mock.patch("api.appgate._http", lambda: http), \
                mock.patch("api.appgate.insecure_api_enabled", lambda: True), \
                mock.patch.object(appgate, "_PEER_VERSION_SEEN", {}), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(RuntimeError) as cm:
                client.login("u", "p")
        text = str(cm.exception)
        self.assertTrue(text.startswith("Could not reach the Controller at any address: "))
        self.assertEqual(text.count("ctrl.example"), 1)
        self.assertIn("192.0.2.50 (no answer on port", text)

    def test_connection_times_survive_restart(self) -> None:
        import time as _time

        import ssh.client as sc

        folder = tempfile.mkdtemp()
        try:
            path = os.path.join(folder, "ssh-recent.json")
            with mock.patch.object(sc, "_CONN_FILE", path), mock.patch.object(sc, "_CONN_TIMES", {}), \
                    mock.patch.object(sc, "_CONN_COUNTS", {}):
                for _ in range(4):
                    sc._count_conn("box.example", "login")
                sc._save_conn_times()
            with open(path, encoding="utf-8") as fh:
                saved = json.load(fh)
            self.assertEqual(len(saved["box.example"]), 4)
            with mock.patch.object(sc, "_CONN_FILE", path), mock.patch.object(sc, "_CONN_TIMES", {}):
                sc._load_conn_times()  # a fresh session (restart) reads them back
                self.assertEqual(len(sc._recent_times(["box.example"])), 4)
            old = {"box.example": [_time.time() - 10_000]}
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(old, fh)
            with mock.patch.object(sc, "_CONN_FILE", path), mock.patch.object(sc, "_CONN_TIMES", {}):
                sc._load_conn_times()
                self.assertEqual(sc._recent_times(["box.example"]), [])
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class EleventhBatchTests(unittest.TestCase):
    """Typed-word and 1/2/Q prompts ask again, menu 3 preview wording, background output held, old report names pruned, NTP name hint."""

    def test_typed_word_reasks_and_q_cancels(self) -> None:
        from core import utils

        answers = iter(["dlete", "delete"])
        err = io.StringIO()
        with mock.patch("builtins.input", lambda p="": next(answers)), mock.patch("sys.stderr", err),                 mock.patch("sys.stdout", io.StringIO()):
            self.assertTrue(utils.confirm_typed_word("? ", "delete"))
        self.assertIn("That was not 'delete'", err.getvalue())
        for cancel in ("q", "", "N"):
            with mock.patch("builtins.input", lambda p="", c=cancel: c), mock.patch("sys.stdout", io.StringIO()):
                self.assertFalse(utils.confirm_typed_word("? ", "delete"))

    def test_choice_reasks_with_reason(self) -> None:
        from core import utils

        answers = iter(["a", "3", "2"])
        err = io.StringIO()
        with mock.patch("builtins.input", lambda p="": next(answers)), mock.patch("sys.stderr", err):
            self.assertEqual(utils.prompt_choice("Select 1, 2, or Q: ", ("1", "2", "q")), "2")
        self.assertEqual(err.getvalue().count("Choose 1, 2 or Q."), 2)
        with mock.patch("builtins.input", lambda p="": "\x18"), mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(KeyboardInterrupt):
                utils.prompt_choice("? ", ("1", "q"))

    def test_preview_word(self) -> None:
        from core.inventory import STATUS_PREVIEW, Target
        from core.ui import run_summary

        box = Target(appliance_id="a1", hostname="a1")
        box.status = STATUS_PREVIEW
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            run_summary([box], preview=True, preview_word="to run (each box's state is read when it runs)")
        self.assertIn("1 to run", out.getvalue())
        self.assertNotIn("would change", out.getvalue())

    def test_background_keeps_streams_until_drained(self) -> None:
        from concurrent.futures import Future

        from core import batch
        from core.inventory import Target

        real_out, real_err = sys.stdout, sys.stderr
        routed_out = batch._ThreadRoutedStream(real_out, "out")
        routed_err = batch._ThreadRoutedStream(real_err, "err")
        fut = Future()
        buf = batch._BoxBuffer()
        try:
            sys.stdout, sys.stderr = routed_out, routed_err
            batch._keep_streams_for_background(real_out, real_err)
            with batch._BACKGROUND_LOCK:
                batch._BACKGROUND.append((Target(appliance_id="a1", hostname="a1"), fut, buf))
            batch.drain_background_output(out=io.StringIO(), err=io.StringIO())
            self.assertIs(sys.stdout, routed_out)  # still running: lines stay held
            buf.append(("out", "late line\n"))
            fut.set_result(None)
            shown = io.StringIO()
            batch.drain_background_output(out=shown, err=shown)
            self.assertIn("late line", shown.getvalue())
            self.assertIs(sys.stdout, real_out)
            self.assertIsNone(batch._SAVED_STREAMS)
        finally:
            sys.stdout, sys.stderr = real_out, real_err
            batch._SAVED_STREAMS = None
            with batch._BACKGROUND_LOCK:
                batch._BACKGROUND.clear()

    def test_old_report_names_pruned(self) -> None:
        from core import reports

        folder = tempfile.mkdtemp()
        try:
            names = ["acas-harden-20260922T170126Z.json", "acas-harden-20261205T013117_553223Z.json",
                     "acas-harden-20261205T013239_928631Z.json", "acas-20260922T170126Z.json"]
            for n in names:
                open(os.path.join(folder, n), "w").close()
            with mock.patch.object(reports, "REPORT_KEEP", 2):
                reports._prune_reports(folder, "acas-harden")
            left = sorted(os.listdir(folder))
            self.assertEqual(left, ["acas-20260922T170126Z.json", "acas-harden-20261205T013117_553223Z.json",
                                    "acas-harden-20261205T013239_928631Z.json"])
        finally:
            shutil.rmtree(folder, ignore_errors=True)

    def test_ntp_name_hint(self) -> None:
        from tools import ntp

        v6_first = ("2001:db8::8 STREAM time.example\n2001:db8::8 DGRAM\n"
                    "192.0.2.8 STREAM\n192.0.2.8 DGRAM\n")
        # chrony uses the IPv6 address: blame it, and offer the IPv4 one from the lookup.
        hint = ntp._name_hint(v6_first, "time.example", ["2001:db8::8"])
        self.assertIn("chrony is using the IPv6 address 2001:db8::8", hint)
        self.assertIn("give the IPv4 address (192.0.2.8)", hint)
        # chrony uses IPv4 although the lookup lists IPv6 first (the lab case): no address hint.
        self.assertEqual(ntp._name_hint(v6_first, "time.example", ["192.0.2.8"]), "")
        # chrony has no address: the lookup decides.
        self.assertIn("does not resolve", ntp._name_hint("", "time.example"))
        self.assertIn("resolves to 2001:db8::8, 192.0.2.8, but chrony has no source",
                      ntp._name_hint(v6_first, "time.example"))
        self.assertEqual(ntp._named_server_hint(object(), None, "192.0.2.8"), "")

    def test_named_server_hint_reads_chrony_address(self) -> None:
        from tools import ntp

        out_v4 = "Remote address  : 192.0.2.8 (C0000208)\nStratum         : 0\n"
        out_v6 = "Remote address  : 2001:db8::8 (ABCD)\nStratum         : 0\n"
        self.assertEqual(ntp._chrony_addresses(out_v6), ["2001:db8::8"])
        session = mock.MagicMock()
        session.resolve_name.return_value = "2001:db8::8 STREAM time.example\n192.0.2.8 STREAM\n"
        # IPv4 in use: no box lookup at all.
        self.assertEqual(ntp._named_server_hint(session, None, "time.example", out_v4), "")
        session.resolve_name.assert_not_called()
        hint = ntp._named_server_hint(session, None, "time.example", out_v6)
        self.assertIn("chrony is using the IPv6 address 2001:db8::8", hint)
        session.resolve_name.side_effect = RuntimeError("ssh down")
        self.assertEqual(ntp._named_server_hint(session, None, "time.example", ""), "")

    def test_menu_enter_shows_finished_background_box(self) -> None:
        import main

        drained = []
        answers = iter(["", "", "q"])
        out = io.StringIO()
        with mock.patch("core.batch.drain_background_output", lambda: drained.append(1)), \
                mock.patch("builtins.input", lambda p="": next(answers)), mock.patch("sys.stdout", out):
            self.assertEqual(main._prompt_menu_choice(), "q")
        self.assertNotIn("Invalid choice", out.getvalue())
        self.assertGreaterEqual(len(drained), 3)  # before the menu and before each prompt

    def test_s_tokens_mix_with_rows(self) -> None:
        from core import inventory
        from core.inventory import Target

        rows = [Target(appliance_id="a1", hostname="a1"), Target(appliance_id="a2", hostname="a2")]
        for answer, kept, pick in (("+1,+S1", ["a1"], "S1"), ("-1,S2", ["a2"], "S2"),
                                   ("-1-2,+S1", [], "S1"), ("+S1,s2", [], "S1,s2")):
            got = {}
            with mock.patch("builtins.input", lambda p="", a=answer: a), mock.patch("sys.stdout", io.StringIO()), \
                    mock.patch("sys.stderr", io.StringIO()):
                picked = inventory.prompt_exclusions(rows, skipped_count=2, skipped_pick=got)
            self.assertEqual([t.appliance_id for t in picked], kept, answer)
            self.assertEqual(got.get("raw"), pick, answer)

    def test_redact_line_hides_communities(self) -> None:
        from core.snmp_model import redact_line

        self.assertEqual(redact_line("rocommunity s3cret 192.0.2.0/24"), "rocommunity (community hidden)")
        self.assertEqual(redact_line("  com2sec net default pub"), "com2sec (community hidden)")
        self.assertEqual(redact_line("createUser SW SHA-512 -l 0xaa"), "createUser SW (keys hidden)")
        self.assertEqual(redact_line("sysLocation lab"), "sysLocation lab")

    def test_typed_yes_shares_the_word_loop(self) -> None:
        from core import utils

        out = io.StringIO()
        with mock.patch("builtins.input", lambda p="": "n"), mock.patch("sys.stdout", out):
            self.assertFalse(utils.confirm_typed_yes("? "))
        self.assertEqual(out.getvalue(), "")  # callers print their own cancel line
        with mock.patch("builtins.input", lambda p="": "q"), mock.patch("sys.stdout", out):
            self.assertFalse(utils.confirm_typed_word("? ", "delete"))
        self.assertIn("Not done.", out.getvalue())

    def test_remaining_prompts_reask(self) -> None:
        from core import prompts

        answers = iter(["x", "2"])
        err = io.StringIO()
        with mock.patch("builtins.input", lambda p="": next(answers)), mock.patch("sys.stderr", err), \
                mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(prompts._prompt_cred_scope(2), "per")
        self.assertIn("Choose 1, 2, 3 or Q.", err.getvalue())

    def test_sshbrute_defaults_match_box_rule(self) -> None:
        import config as cfg

        self.assertEqual((cfg.SSHBRUTE_WINDOW_SEC, cfg.SSHBRUTE_WARN_AT), (300, 7))


if __name__ == "__main__":
    unittest.main()
