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


if __name__ == "__main__":
    unittest.main()
