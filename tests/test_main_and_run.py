"""Main menu, settings, first run, staying open after a save, box selection and the shared run flow.

Temporary files and scripted input only; no Controller or SSH host.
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
from core.inventory import STATUS_OK, Target  # noqa: E402



def _box(collective: int, aid: str, status: str) -> Target:
    """A minimal appliance in one collective with a run status."""
    t = Target(appliance_id=aid, hostname=aid, collective=collective)
    t.status = status
    return t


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
        """Enter, a bad token then Enter, or a No include nothing."""
        from core import run

        box = Target(appliance_id="c1", hostname="ctrl", collective=1, health="warning",
                     skip_reason="not healthy (warning)")
        for answers in (["",], ["S9", ""], ["S1", "n"]):
            with mock.patch("builtins.input", side_effect=answers), mock.patch("sys.stdout", io.StringIO()),                     mock.patch("sys.stderr", io.StringIO()):
                self.assertEqual(run._offer_skipped([box]), [])


class StayOpenTests(unittest.TestCase):
    """Menu C returns to the menu after a save; menu S restarts through the launcher."""

    def test_settings_save_restarts_only_through_launcher(self) -> None:
        """Launcher set: exit 75. No launcher, or a menu argument: exit 0 with a relaunch line."""
        import main

        with mock.patch.dict(os.environ, {"AGTK_LAUNCHER": "1"}), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                main._after_settings_save(False)
        self.assertEqual(ctx.exception.code, main.RESTART_EXIT_CODE)
        for env, noninteractive in (({}, False), ({"AGTK_LAUNCHER": "1"}, True)):
            with mock.patch.dict(os.environ, env, clear=True), mock.patch("sys.stdout", io.StringIO()):
                with self.assertRaises(SystemExit) as ctx:
                    main._after_settings_save(noninteractive)
            self.assertEqual(ctx.exception.code, 0)

    def test_credentials_save_forgets_session_state(self) -> None:
        """Peer versions, providers, SSH addresses and the CA name guard are cleared."""
        import api.appgate as appgate
        import main
        from core import ca_pin
        from core import inventory

        import api.inventory as api_inventory

        appgate._PEER_VERSION_SEEN["ctrl"] = "25"
        appgate._PROVIDERS_SEEN["ctrl"] = ["local"]
        api_inventory._STATUS_RETRY_USELESS.add("ctrl")
        inventory._SESSION_SSH_HOST["box"] = "192.0.2.5"
        ca_pin._seen_safe["ctrl"] = "ctrl"
        main._forget_session_state()
        self.assertFalse(appgate._PEER_VERSION_SEEN or appgate._PROVIDERS_SEEN or api_inventory._STATUS_RETRY_USELESS)
        self.assertFalse(inventory._SESSION_SSH_HOST or ca_pin._seen_safe)

    def test_menu_c_save_returns_to_menu(self) -> None:
        """After a menu C save the loop shows the menu again (Q then ends it) instead of exiting."""
        import main

        choices = iter(["c", "q"])
        forgot = []
        with mock.patch.object(main, "_prompt_menu_choice", lambda: next(choices)), \
                mock.patch.object(main, "_run_selected_tool", lambda c, r: 0), \
                mock.patch.object(main, "_forget_session_state", lambda: forgot.append(1)), \
                mock.patch.dict(os.environ, {"AGTK_RESTARTED": "1"}), mock.patch("sys.stdout", io.StringIO()):
            main._cli([])
        self.assertEqual(forgot, [1])


class RunFlowTests(unittest.TestCase):
    """Confirmed stop, the scope question, skipped-box order and Q at the exclude prompts."""

    def test_confirmed_stop_prints_counts_and_does_not_ask_again(self) -> None:
        """A confirmed stop: closing counts printed, report written, and the menu returns 130 without a prompt."""
        import main
        from core import run
        from core.utils import OperatorStop

        box = _box(1, "a", "preview")
        reports = []

        def apply(confirmed):
            confirmed[0].status = STATUS_OK
            raise OperatorStop

        err = io.StringIO()
        with mock.patch("builtins.input", lambda *_: "y"), mock.patch("sys.stderr", err), \
                mock.patch("sys.stdout", err):
            with self.assertRaises(OperatorStop):
                run.preview_then_apply([box], preview=lambda: None, apply=apply,
                                       report=lambda dry, at: reports.append(dry), prompt="Apply to {boxes}?")
        self.assertEqual(reports, [True, False])
        self.assertIn("1 OK", err.getvalue())

        def boom(choice):
            raise OperatorStop

        asked = []
        import ssh.client as ssh_client

        state = os.path.join(tempfile.mkdtemp(), "ssh-recent.json")  # keep the pool's state file out of reports/
        with mock.patch.object(main, "_dispatch_tool", boom), \
                mock.patch.object(main, "_ask_cancel_job", lambda: asked.append(1) or True), \
                mock.patch.object(ssh_client, "_CONN_FILE", state), \
                mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(main._run_selected_tool("3", []), 130)
        self.assertEqual(asked, [])

    def test_no_scope_question_when_all_present(self) -> None:
        """Every field in every row: no "Credential entry" question even though a value fails a check."""
        from core import prompts as P

        cols = [{"index": str(i), "fqdn": f"c{i}", "ssh_username": "cz", "ssh_password": "weakpass",
                 "ssh_password_new": "weakpass"} for i in (1, 2)]
        with mock.patch.object(P, "LAB_MODE", False), mock.patch.object(P, "_prompt_cred_scope",
                                                                        side_effect=AssertionError("asked")):
            P._prepare_collectives({}, cols, need_ssh=True, need_snmp=False, need_new_password=True)

    def test_skipped_listed_before_exclude_prompt(self) -> None:
        """The S1 list prints under the table, before the exclude question."""
        from core import run

        ok_box = Target(appliance_id="g1", hostname="gw", ssh_fqdn="gw.example", collective=1)
        warn_box = Target(appliance_id="c1", hostname="ctrl", ssh_fqdn="ctrl.example", collective=1,
                          health="warning", skip_reason="not healthy (warning)")

        class _Client:
            """One selectable, one skipped."""
            fallback_ip = ""
            fqdn = "ctrl.example"

            def list_targets(self, collective, fallback_ip, collective_fqdn, skipped_out=None):
                skipped_out.append(warn_box)
                return [ok_box]

        out = io.StringIO()
        prompts = []

        def _input(prompt=""):
            prompts.append((prompt, out.getvalue()))
            return ""

        with mock.patch("builtins.input", _input), mock.patch("sys.stdout", out), mock.patch("sys.stderr", io.StringIO()):
            run.select_appliances({1: _Client()}, step="[2/3]")
        exclude_prompt, before = prompts[0]
        self.assertIn("Appliances", exclude_prompt)
        self.assertIn("Skipped for health", before)

    def test_q_cancels_exclude_prompts(self) -> None:
        """Q at the collective and appliance exclude prompts cancels with nothing done."""
        from core import inventory
        from core import prompts

        cols = [{"index": 1, "fqdn": "ctrl.example.com", "agip": "192.0.2.1"},
                {"index": 2, "fqdn": "ctrl2.example.com", "agip": "192.0.2.2"}]
        with mock.patch("builtins.input", lambda *_: "q"), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(SystemExit):
                prompts._exclude_collectives(cols)
            with self.assertRaises(SystemExit):
                inventory.prompt_exclusions([_box(1, "a1", "pending"), _box(1, "a2", "pending")])


class SelectionTests(unittest.TestCase):
    """Enter = all, -N skips, +N runs only those; a sign carries until the next one."""

    KEYS = [{"1", "a.example.com"}, {"2"}, {"3"}, {"4"}, {"5"}, {"6"}, {"7"}, {"8"}]

    def _kept(self, raw):
        from core.checks import select_rows

        kept, unmatched, _only = select_rows(raw, self.KEYS)
        self.assertEqual(unmatched, [])
        return [i + 1 for i in kept]

    def test_signs_carry_forward(self) -> None:
        self.assertEqual(self._kept("+1-5,7,8,-2"), [1, 3, 4, 5, 7, 8])
        self.assertEqual(self._kept("-1,3"), [2, 4, 5, 6, 7, 8])
        self.assertEqual(self._kept("-1-3,+5"), [5])
        self.assertEqual(self._kept("-a.example.com"), [2, 3, 4, 5, 6, 7, 8])

    def test_bare_or_lone_sign_refused(self) -> None:
        from core.checks import select_rows

        for raw in ("1,3", "1-3", "+", "-, 2", ", ,", "-1-", "-" + "9" * 5000, "+1-9999999999"):
            with self.assertRaises(ValueError):
                select_rows(raw, self.KEYS)

    def test_unmatched_part_reported(self) -> None:
        from core.checks import select_rows

        _kept, unmatched, _only = select_rows("+2,9", self.KEYS)
        self.assertEqual(unmatched, ["+9"])

    def test_prompts_ask_again_then_select(self) -> None:
        """A bare list and an answer that keeps nothing are asked again; + then keeps only those."""
        from core import inventory
        from core import prompts

        cols = [{"index": 1, "fqdn": "ctrl.example.com"}, {"index": 2, "fqdn": "ctrl2.example.com"}]
        answers = iter(["1", "-1,2", "+2"])
        out = io.StringIO()
        with mock.patch("builtins.input", lambda *_: next(answers)), mock.patch("sys.stdout", out), \
                mock.patch("sys.stderr", io.StringIO()):
            kept = prompts._exclude_collectives(cols)
        self.assertEqual([c["index"] for c in kept], [2])
        self.assertIn("Running collective 2", out.getvalue())
        boxes = [_box(1, "a1", "pending"), _box(1, "a2", "pending"), _box(2, "b1", "pending")]
        answers = iter(["-2"])
        with mock.patch("builtins.input", lambda *_: next(answers)), mock.patch("sys.stdout", io.StringIO()):
            kept = inventory.prompt_exclusions(boxes)
        self.assertEqual([t.appliance_id for t in kept], ["a1", "b1"])


class SkippedOnlyTests(unittest.TestCase):
    """Boxes set aside for health can be run on their own, still after the include confirm."""

    def _select(self, answers):
        from core import run

        healthy = _box(1, "a1", "pending")
        sick = _box(1, "s1", "pending")
        sick.health = "warning"
        keys = iter(answers)
        from core import inventory

        pick = {}
        with mock.patch("builtins.input", lambda *_: next(keys)), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            picked = inventory.prompt_exclusions([healthy], skipped_count=1, skipped_pick=pick)
            picked += run._offer_skipped([sick], listed=True, preset=pick.get("raw", ""))
        return [t.appliance_id for t in picked]

    def test_s_tokens_run_only_skipped(self) -> None:
        self.assertEqual(self._select(["+S1", "y"]), ["s1"])
        self.assertEqual(self._select(["s1", "n"]), [])

    def test_empty_selection_offers_skipped(self) -> None:
        # -1 leaves no healthy box: yes runs only skipped ones, which are then picked and confirmed.
        self.assertEqual(self._select(["-1", "y", "S1", "y"]), ["s1"])
        # No: the appliance list is asked again.
        self.assertEqual(self._select(["-1", "n", "", ""]), ["a1"])


class MainMenuTests(unittest.TestCase):
    """Status line, relative paths and the recently-changed note."""

    def test_status_line_flags_risky_settings(self) -> None:
        import main

        with mock.patch.object(config, "DEBUG", True), mock.patch.object(config, "CNSA_STRICT", False):
            line = main._status_line()
        self.assertIn("DEBUG on", line)
        self.assertIn("CNSA_STRICT off", line)
        self.assertIn("credentials.json", line)

    def test_display_path_relative(self) -> None:
        from core.utils import REPO_ROOT, display_path

        self.assertEqual(display_path(os.path.join(REPO_ROOT, "reports", "x.json")), os.path.join("reports", "x.json"))

    def test_recent_change_note(self) -> None:
        from datetime import datetime, timedelta, timezone
        from core import run

        box = _box(1, "a1", "pending")
        box.health = "warning"
        box.updated = (datetime.now(timezone.utc) - timedelta(minutes=3)).isoformat().replace("+00:00", "Z")
        self.assertIn("changed 3 min ago", run._recent_change_note(box))
        box.updated = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
        self.assertEqual(run._recent_change_note(box), "")
        box.health, box.updated = "offline", datetime.now(timezone.utc).isoformat()
        self.assertEqual(run._recent_change_note(box), "")


class PreLoginPromptTests(unittest.TestCase):
    """Q and Enter at the add-another and added-FQDN prompts, before any login."""

    def _answers(self, fn, answers):
        it = iter(answers)
        with mock.patch("builtins.input", lambda *_: next(it)),                 mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            return fn()

    def test_add_another_q_cancels(self) -> None:
        from core import prompts

        with self.assertRaises(SystemExit) as cm:
            self._answers(lambda: prompts._ask_add_another("x: "), ["q"])
        self.assertEqual(cm.exception.code, 0)
        self.assertTrue(self._answers(lambda: prompts._ask_add_another("x: "), ["y"]))
        self.assertFalse(self._answers(lambda: prompts._ask_add_another("x: "), [""]))

    def test_added_fqdn_enter_drops_q_cancels(self) -> None:
        from core import prompts

        self.assertEqual(self._answers(lambda: prompts._ask_added_fqdn(4), [""]), "")
        with self.assertRaises(SystemExit):
            self._answers(lambda: prompts._ask_added_fqdn(4), ["Q"])
        got = self._answers(lambda: prompts._ask_added_fqdn(4), ["not a host!", "ctrl.example.com"])
        self.assertEqual(got, "ctrl.example.com")


class MenuCBackTests(unittest.TestCase):
    """Menu C's Controller FQDN and IP prompts: B keeps the current value instead of being refused."""

    def test_b_keeps_fqdn_and_ip(self) -> None:
        from tools import credentials_editor as ce

        with mock.patch.object(ce, "load_document", lambda path: ({"collectives": []}, None)):
            ed = ce.CredentialsEditor("unused.json")
        with mock.patch("builtins.input", lambda *_: "b"), mock.patch("sys.stdout", io.StringIO()):
            self.assertEqual(ed._ask_fqdn("ctrl.example.com", None), "ctrl.example.com")
            self.assertEqual(ed._ask_fqdn("", None), "")
            self.assertEqual(ed._ask_agip("192.0.2.10"), "192.0.2.10")


class TypedYesTests(unittest.TestCase):
    """The shared YES confirm asks again on a wrong answer; only exact YES applies."""

    def _run(self, answers):
        from core.utils import confirm_typed_yes

        it = iter(answers)
        err = io.StringIO()
        with mock.patch("builtins.input", lambda *_: next(it)), mock.patch("sys.stderr", err):
            return confirm_typed_yes("x: "), err.getvalue()

    def test_reasks_then_applies_or_cancels(self) -> None:
        ok, err = self._run(["yes", "y", "YES"])
        self.assertTrue(ok)
        self.assertEqual(err.count("Type YES in capitals"), 2)
        for cancel in ("", "n", "No", "q", "QUIT"):
            self.assertFalse(self._run([cancel])[0], cancel)
        self.assertFalse(self._run(["Y"])[0])

    def test_ctrl_c_at_typed_yes_is_a_prompt_wait(self) -> None:
        """core.ui installs input() under its own name, so a prompt helper needs no entry of its own."""
        import sys as _sys

        import main
        from core import ui  # noqa: F401 - installs the input wrapper
        from core import utils

        seen = []

        def raw(_prompt=""):
            seen.append(main._in_stdin_wait(_sys._getframe()))
            return "n"

        with mock.patch.object(ui, "_builtin_input", raw), mock.patch("sys.stderr", io.StringIO()):
            utils.confirm_typed_yes("Type YES: ")
        self.assertEqual(seen, [True])


if __name__ == "__main__":
    unittest.main()
