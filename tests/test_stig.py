"""Menu 7 (STIG hardening): the box script against a fake cz-config, the reboot plan, the reboot loop.

No Controller or SSH host: the script runs in a local bash with a fake
cz-config that keeps its values in files, and the reboot loop gets a fake API
client and SSH session.
"""
import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "app"))

from core.inventory import Target  # noqa: E402
from core.stig_plan import plan_reboots  # noqa: E402
from ssh import stig  # noqa: E402

# A fake cz-config: values live in files under $STORE; "get -j" prints booleans
# bare, like the real one; unset booleans read false and kernel options "quiet".
FAKE_CZ_CONFIG = r'''#!/bin/bash
store="$STORE"
op="$1"; shift
j=""
if [ "$1" = "-j" ]; then j=1; shift; fi
key=$(printf '%s' "$1" | tr '/' '_')
case "$op" in
  get)
    if [ -f "$store/$key" ]; then cat "$store/$key"
    elif [ "$1" = "kernel/cmdlineOptions" ]; then printf 'quiet'
    elif [ -n "$j" ]; then printf 'false'
    fi ;;
  set)
    [ -f "$store/fail_$key" ] && exit 1
    printf '%s' "$2" > "$store/$key" ;;
esac
'''


def _bash() -> str:
    """A POSIX bash to run the script with, or "" (Windows' WSL launcher in System32 is not used)."""
    found = shutil.which("bash") or ""
    if not found or "system32" in found.lower():
        git_bash = r"C:\Program Files\Git\bin\bash.exe"
        return git_bash if os.path.isfile(git_bash) else ""
    return found


def _posix(path: str) -> str:
    """C:/x as /c/x: Git Bash splits PATH at ":", so a drive letter there breaks the entry."""
    if len(path) > 2 and path[1] == ":" and path[0].isalpha():
        return "/" + path[0].lower() + path[2:]
    return path


class ScriptTests(unittest.TestCase):
    """The real script, run twice: the first run changes everything, the second nothing."""

    def setUp(self) -> None:
        self.bash = _bash()
        if not self.bash:
            self.skipTest("no bash to run the script with")
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        p = lambda *a: os.path.join(self.tmp, *a).replace("\\", "/")  # noqa: E731
        self.store, self.bin = p("store"), p("bin")
        os.makedirs(self.store)
        os.makedirs(self.bin)
        os.makedirs(p("customization"))
        with open(p("banner.txt"), "w", newline="\n") as fh:
            fh.write("You are accessing a U.S. Government (USG) Information System.\nLine two.\n")
        with open(p("shadow"), "w", newline="\n") as fh:
            fh.write("root:!:19000::::::\ncz:$6$salt$hashvalue:19000:0:99999:7:::\n")
        with open(os.path.join(self.bin, "cz-config"), "w", newline="\n") as fh:
            fh.write(FAKE_CZ_CONFIG)
        os.chmod(os.path.join(self.bin, "cz-config"), 0o755)
        # A box that still allows passwordless sudo, so all 11 settings differ.
        with open(os.path.join(self.store, "users_0_nopasswd"), "w") as fh:
            fh.write("true")
        self.paths = {"cust": p("customization"), "banner": p("banner.txt"), "dropin": p("dropin"),
                      "shadow": p("shadow")}

    def _run(self, mode: str) -> dict:
        with mock.patch.object(stig, "STIG_CUSTOMIZATION_DIR", self.paths["cust"]), \
                mock.patch.object(stig, "STIG_BANNER_FILE", self.paths["banner"]), \
                mock.patch.object(stig, "ACAS_SUDOERS_DROPIN", self.paths["dropin"]), \
                mock.patch.object(stig, "SHADOW_FILE", self.paths["shadow"]):
            script = stig.stig_script(mode)
        script_path = os.path.join(self.tmp, f"{mode}.sh")
        with open(script_path, "w", newline="\n") as fh:
            fh.write(f'export PATH="{_posix(self.bin)}:$PATH"\nexport STORE="{self.store}"\n' + script)
        proc = subprocess.run([self.bash, script_path.replace("\\", "/")], capture_output=True, text=True,
                              timeout=60)
        self.out = proc.stdout
        result = stig.parse_result(proc.stdout)
        result["rc"] = proc.returncode
        return result

    def _store(self) -> dict:
        """Every stored cz-config value, to show a run changed nothing."""
        out = {}
        for name in os.listdir(self.store):
            with open(os.path.join(self.store, name)) as fh:
                out[name] = fh.read()
        return out

    def _value(self, path: str) -> str:
        with open(os.path.join(self.store, path.replace("/", "_"))) as fh:
            return fh.read()

    def test_check_changes_nothing(self) -> None:
        before = self._store()
        result = self._run("check")
        self.assertEqual(len(result["diff"]), len(stig.STIG_SETTINGS), self.out)
        self.assertEqual(result["changed"], [])
        self.assertEqual(self._store(), before)

    def test_apply_then_apply_again_changes_nothing(self) -> None:
        first = self._run("apply")
        self.assertEqual(first["rc"], 0, self.out)
        self.assertEqual(len(first["changed"]), len(stig.STIG_SETTINGS), self.out)
        self.assertEqual(self._value("kernel/cmdlineOptions"), "quiet audit=1 module_blacklist=usb_storage")
        self.assertEqual(self._value("users/0/encrypted-password"), "$6$salt$hashvalue")
        self.assertEqual(self._value("users/0/nopasswd"), "false")
        self.assertTrue(self._value("motd/issue").startswith("You are accessing"))
        # Second run: no double hardening, no repeated kernel options.
        second = self._run("apply")
        self.assertEqual(second["rc"], 0, self.out)
        self.assertEqual(second["changed"], [], self.out)
        self.assertEqual(len(second["same"]), len(stig.STIG_SETTINGS))
        self.assertEqual(self._value("kernel/cmdlineOptions"), "quiet audit=1 module_blacklist=usb_storage")

    def test_hash_never_printed(self) -> None:
        self._run("apply")
        self.assertNotIn("hashvalue", self.out)

    def test_value_that_does_not_stick_fails(self) -> None:
        with open(os.path.join(self.store, "fail_hardening_hardenSSH"), "w") as fh:
            fh.write("x")
        result = self._run("apply")
        self.assertNotEqual(result["rc"], 0)
        self.assertIn("hardening/hardenSSH set", result["fail"])
        self.assertIn("SSH hardening (set failed)", stig.describe(result["fail"]))

    def test_prechecks_stop_before_any_change(self) -> None:
        cases = {
            "no-customization": lambda: os.rmdir(self.paths["cust"]),
            "no-banner": lambda: os.remove(self.paths["banner"]),
            "acas-unhardened": lambda: open(self.paths["dropin"], "w").close(),
            "no-cz-hash": lambda: open(self.paths["shadow"], "w").write("cz:!:1::::::\n"),
        }
        for reason, breaker in cases.items():
            self.tearDown_one = None
            self.setUp()
            breaker()
            before = self._store()
            result = self._run("apply")
            self.assertEqual(result["pre"], reason, self.out)
            self.assertNotEqual(result["rc"], 0)
            self.assertEqual(self._store(), before, reason)


class ParseTests(unittest.TestCase):
    """Markers to lists; a pre-check failure becomes the plain reason."""

    def test_parse(self) -> None:
        text = ("STIG_START\nSTIG_SAME hardening/auditd\nSTIG_DIFF kernel/audit=1\nSTIG_CHANGED motd/issue\n"
                "STIG_FAIL users/0/nopasswd verify\nSTIG_DONE\n")
        r = stig.parse_result(text)
        self.assertEqual((r["same"], r["diff"], r["changed"], r["fail"], r["done"]),
                         (["hardening/auditd"], ["kernel/audit=1"], ["motd/issue"], ["users/0/nopasswd verify"], True))
        self.assertEqual(stig.parse_result("STIG_FAIL pre no-banner\nSTIG_DONE\n")["pre"], "no-banner")

    def test_run_raises_plain_reason(self) -> None:
        session = object.__new__(stig.StigHarden)
        with mock.patch.object(stig.StigHarden, "_with_ssh_endpoints",
                               lambda self, host, fn, **k: (1, "STIG_FAIL pre acas-unhardened\nSTIG_DONE\n")):
            with self.assertRaisesRegex(ValueError, "menu 3 has unhardened"):
                session.apply("box")


def _box(name, funcs, site="s1", aid=None):
    return Target(appliance_id=aid or name, hostname=name, ssh_fqdn=f"{name}.example.com", collective=1,
                  functions=list(funcs), site_id=site)


class PlanTests(unittest.TestCase):
    """sdpctl's order: primary Controller, other Controllers one by one, then per-site batches."""

    def test_order_and_site_limit(self) -> None:
        boxes = [_box("ctrl-b", ["controller"]), _box("ctrl-a", ["controller"]), _box("ctrl-c", ["controller"]),
                 _box("gw1", ["gateway"], "s1"), _box("gw2", ["gateway"], "s1"), _box("gw3", ["gateway"], "s2"),
                 _box("lf1", ["logForwarder"], "s1"), _box("portal1", ["portal"]), _box("ta1", ["telemetryAggregator"])]
        batches = plan_reboots(boxes, primary_id="ctrl-c", max_unavailable=1)
        names = [[t.hostname for t in b] for b in batches]
        self.assertEqual(names[:3], [["ctrl-c"], ["ctrl-a"], ["ctrl-b"]])
        rest = batches[3:]
        for b in rest:
            for site in ("s1", "s2"):
                self.assertLessEqual(sum(1 for t in b if "gateway" in t.functions and t.site_id == site), 1)
        flat = [t.hostname for b in batches for t in b]
        self.assertEqual(sorted(flat), sorted(t.hostname for t in boxes))
        self.assertEqual(len(flat), len(set(flat)))

    def test_max_unavailable_two(self) -> None:
        gws = [_box(f"gw{i}", ["gateway"], "s1") for i in range(4)]
        batches = plan_reboots(gws, max_unavailable=2)
        self.assertEqual([len(b) for b in batches], [2, 2])
        self.assertEqual(plan_reboots(gws, max_unavailable=0)[0].__len__(), 1)

    def test_empty(self) -> None:
        self.assertEqual(plan_reboots([]), [])


class RebootLoopTests(unittest.TestCase):
    """Maintenance mode for non-primary Controllers, wait for down and back, stop at the first failure."""

    def setUp(self) -> None:
        from tools import stig as tool

        self.tool = tool
        tool._REBOOTS.clear()
        for name, value in (("STIG_POLL_MIN", 0), ("STIG_POLL_MAX", 0), ("STIG_DOWN_WAIT", 1), ("STIG_READY_WAIT", 1),
                            ("STIG_MAINTENANCE_WAIT", 1)):
            p = mock.patch.object(tool, name, value)
            p.start()
            self.addCleanup(p.stop)
        p = mock.patch.object(tool.time, "sleep", lambda s: None)
        p.start()
        self.addCleanup(p.stop)

    def _client(self, never_back=()):
        calls = []

        class Client:
            fqdn = "ctrl-a.example.com"
            agip = ""

            def __init__(self):
                self.down = set()

            def set_maintenance(self, aid, enabled):
                calls.append(("maint", aid, enabled))
                return "chg"

            def wait_change(self, aid, cid, timeout):
                calls.append(("wait", aid))

            def appliance_state(self, aid):
                if aid in self.down and aid not in never_back:
                    self.down.discard(aid)
                    return "appliance_ready", "healthy"
                if aid in never_back:
                    return "booting", "offline"
                return "appliance_ready", "healthy"

        client = Client()

        class Session:
            def reboot(self, target):
                calls.append(("reboot", target.appliance_id))
                client.down.add(target.appliance_id)

        return client, Session, calls

    def test_controllers_and_maintenance(self) -> None:
        client, Session, calls = self._client()
        boxes = [_box("ctrl-a", ["controller"]), _box("ctrl-b", ["controller"]), _box("gw1", ["gateway"])]
        answers = {"n": 0}

        def ssh_answers(target):
            answers["n"] += 1
            return answers["n"] % 2 == 0  # down on the first check after a reboot, up on the next

        with mock.patch.object(self.tool, "_session", lambda t, c: Session()), \
                mock.patch.object(self.tool, "_ssh_answers", ssh_answers), mock.patch("sys.stdout", io.StringIO()):
            left = self.tool._reboot_collective(boxes, client, "ctrl-a", [], lambda: None)
        self.assertEqual(left, [])
        reboots = [c[1] for c in calls if c[0] == "reboot"]
        self.assertEqual(reboots, ["ctrl-a", "ctrl-b", "gw1"])
        self.assertNotIn(("maint", "ctrl-a", True), calls)  # the primary is not put in maintenance
        self.assertIn(("maint", "ctrl-b", True), calls)
        self.assertIn(("maint", "ctrl-b", False), calls)

    def test_stops_when_a_box_does_not_come_back(self) -> None:
        client, Session, calls = self._client(never_back=("ctrl-b",))
        boxes = [_box("ctrl-a", ["controller"]), _box("ctrl-b", ["controller"]), _box("gw1", ["gateway"])]
        err = io.StringIO()
        seen = {}

        def ssh_answers(target):
            # Each box: down on the first check after its reboot, up after that.
            seen[target.appliance_id] = seen.get(target.appliance_id, 0) + 1
            return seen[target.appliance_id] > 1

        with mock.patch.object(self.tool, "_session", lambda t, c: Session()), \
                mock.patch.object(self.tool, "_ssh_answers", ssh_answers), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err):
            left = self.tool._reboot_collective(boxes, client, "ctrl-a", [], lambda: None)
        self.assertEqual([t.hostname for t in left], ["gw1"])
        self.assertNotIn(("reboot", "gw1"), calls)
        self.assertIn("E31", err.getvalue())

    def test_primary_is_the_api_host(self) -> None:
        client, _Session, _calls = self._client()
        boxes = [_box("ctrl-b", ["controller"]), _box("ctrl-a", ["controller"]), _box("gw1", ["gateway"])]
        self.assertEqual(self.tool._primary_id(boxes, client), "ctrl-a")


class MenuTests(unittest.TestCase):
    def test_menu_7(self) -> None:
        import main

        for word in ("7", "stig"):
            self.assertEqual(main._normalize_menu_choice(word), "7")


if __name__ == "__main__":
    unittest.main()
