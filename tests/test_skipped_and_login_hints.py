"""Include prompt for boxes skipped for health (+ / - and ranges), the 403 login hint, and the requests charset warning."""
import io
import os
import sys
import unittest
import warnings
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "app"))

from core import run  # noqa: E402
from core.inventory import Target  # noqa: E402


def _sick(n: int) -> list:
    """n boxes at warning, named w1..wn, as list_targets sets them aside."""
    return [Target(appliance_id=f"w{i}", hostname=f"w{i}", ssh_fqdn=f"w{i}.example.com", collective=1,
                   health="warning", skip_reason="not healthy (warning)") for i in range(1, n + 1)]


def _offer(boxes: list, answers: list, preset: str = "") -> tuple:
    """Run the include prompt with these answers; return (ids picked, stdout, stderr)."""
    keys = iter(answers)
    out, err = io.StringIO(), io.StringIO()
    with mock.patch("builtins.input", lambda *_: next(keys)), mock.patch("sys.stdout", out), \
            mock.patch("sys.stderr", err):
        picked = run._offer_skipped(boxes, listed=True, preset=preset)
    return [t.appliance_id for t in picked], out.getvalue(), err.getvalue()


class SkippedIncludeTests(unittest.TestCase):
    """The include prompt reads + / - and ranges the way the appliance prompt does."""

    def test_answer_rewrite(self) -> None:
        self.assertEqual(run._skipped_answer("S1-S32"), "+1-32")
        self.assertEqual(run._skipped_answer("+s1-32"), "+1-32")
        self.assertEqual(run._skipped_answer("S1,S3"), "+1,3")
        self.assertEqual(run._skipped_answer("-S5"), "-5")
        self.assertEqual(run._skipped_answer("+S1-S10,-S4"), "+1-10,-4")
        self.assertEqual(run._skipped_answer("w2.example.com"), "+w2.example.com")

    def test_range_includes_all(self) -> None:
        picked, out, _ = _offer(_sick(32), ["+S1-S32", "y"])
        self.assertEqual(len(picked), 32)
        # More than ten boxes: the confirm sums them up instead of naming all 32.
        self.assertNotIn("w31", out)

    def test_old_answer_still_works(self) -> None:
        picked, _, _ = _offer(_sick(4), ["S1,S3", "y"])
        self.assertEqual(picked, ["w1", "w3"])

    def test_minus_keeps_the_rest(self) -> None:
        picked, _, _ = _offer(_sick(4), ["-S2", "y"])
        self.assertEqual(picked, ["w1", "w3", "w4"])
        picked, _, _ = _offer(_sick(5), ["+S1-S4,-S3", "y"])
        self.assertEqual(picked, ["w1", "w2", "w4"])

    def test_names_work_like_table_rows(self) -> None:
        picked, _, _ = _offer(_sick(3), ["+w2.example.com", "y"])
        self.assertEqual(picked, ["w2"])

    def test_bad_answer_asks_again(self) -> None:
        picked, _, err = _offer(_sick(3), ["S9", "+", "S2", "y"])
        self.assertEqual(picked, ["w2"])
        self.assertIn("Not a skipped box: S9.", err)
        self.assertNotIn("+9", err)

    def test_bad_preset_asks_again(self) -> None:
        picked, _, _ = _offer(_sick(3), ["S1", "y"], preset="S7")
        self.assertEqual(picked, ["w1"])

    def test_enter_and_no_include_none(self) -> None:
        self.assertEqual(_offer(_sick(3), [""])[0], [])
        self.assertEqual(_offer(_sick(3), ["+S1-S3", "n"])[0], [])

    def test_q_cancels(self) -> None:
        with self.assertRaises(SystemExit):
            _offer(_sick(3), ["q"])

    def test_main_prompt_passes_s_range(self) -> None:
        from core import inventory

        rows = [Target(appliance_id="a1", hostname="a1")]
        got = {}
        with mock.patch("builtins.input", lambda *_: "+S1-S32"), mock.patch("sys.stdout", io.StringIO()):
            picked = inventory.prompt_exclusions(rows, skipped_count=32, skipped_pick=got)
        self.assertEqual(picked, [])
        self.assertEqual(got.get("raw"), "S1-S32")

    def test_e04_hint_when_all_skipped(self) -> None:
        boxes = _sick(2)

        class _Client:
            """Every box is set aside for health."""
            fallback_ip = ""
            fqdn = "ctrl.example.com"

            def list_targets(self, collective, fallback_ip, collective_fqdn, skipped_out=None):
                skipped_out.extend(boxes)
                return []

        err = io.StringIO()
        with mock.patch("builtins.input", lambda *_: ""), mock.patch("sys.stdout", io.StringIO()), \
                mock.patch("sys.stderr", err):
            from core.utils import HaltError

            with self.assertRaises(HaltError):
                run.select_appliances({1: _Client()}, step="[2/3]")
        self.assertIn("+S1-S2", err.getvalue())
        self.assertNotIn("Press Enter to keep all", err.getvalue())


class ForbiddenLoginTests(unittest.TestCase):
    """A 403 at login points at the Admin Role and its Policy, not the password."""

    def _refuse(self, message: str) -> str:
        from api import appgate

        client = object.__new__(appgate.AppGateClient)
        client._login_id_field = "machineId"
        response = mock.Mock(status_code=403, text="")
        response.json.return_value = {"id": "forbidden", "message": message}
        with mock.patch.object(appgate, "DEBUG", False):
            with self.assertRaises(RuntimeError) as ctx:
                client._handle_login_error(response, "AGAPI", "local")
        return str(ctx.exception)

    def test_no_double_period(self) -> None:
        text = self._refuse("You don't have any administration rights.")
        self.assertIn("rights. The account", text)
        self.assertNotIn("..", text)

    def test_login_check_uses_admin_role_hint(self) -> None:
        from api import appgate
        from tools.credentials import login_check

        tester = object.__new__(login_check.LoginCheck)
        err = io.StringIO()
        refused = RuntimeError("API login refused (HTTP 403) for AGAPI: no rights. The account signed in")
        with mock.patch.object(appgate.AppGateClient, "__init__", lambda self, *a, **k: None), \
                mock.patch.object(appgate.AppGateClient, "login", side_effect=refused), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err):
            ok = tester._test_api({"fqdn": "ctrl.example.com", "agip": "", "api_username": "AGAPI",
                                   "api_password": "x"})
        self.assertFalse(ok)
        self.assertIn("Policy", err.getvalue())
        self.assertNotIn("Check the API username and password", err.getvalue())


class CharsetWarningTests(unittest.TestCase):
    """requests' charset warning is filtered; other warnings from requests are not."""

    def test_filtered(self) -> None:
        from core import vendor

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            vendor.quiet_requests_charset_warning()
            warnings.warn_explicit(
                "Unable to find acceptable character detection dependency (chardet or charset_normalizer).",
                UserWarning, "requests/__init__.py", 92, module="requests")
            warnings.warn_explicit("something else", UserWarning, "requests/__init__.py", 93, module="requests")
        texts = [str(w.message) for w in caught]
        self.assertEqual(texts, ["something else"])


class ReadOnlySkipTests(unittest.TestCase):
    """The menu 2 walk sets aside only boxes that cannot answer; change menus still set aside warning."""

    def _list(self, skip_status=None) -> tuple:
        """list_targets on two boxes, one at warning and one offline; return (selectable, skipped) hostnames."""
        from api import appgate

        client = appgate.AppGateClient("ctrl.example.com", api_version="24")
        rows = [{"id": "w", "name": "warn-box", "hostname": "warn-box.example.com", "networking": {}},
                {"id": "o", "name": "off-box", "hostname": "off-box.example.com", "networking": {}}]
        health = {"w": {"id": "w", "status": "warning"}, "o": {"id": "o", "status": "offline"}}
        skipped = []
        kwargs = {} if skip_status is None else {"skip_status": skip_status}
        with mock.patch.object(client, "get_appliances", lambda: list(rows)), \
                mock.patch.object(client, "get_appliance_status", lambda: dict(health)), \
                mock.patch("sys.stderr", io.StringIO()):
            picked = client.list_targets(collective=1, skipped_out=skipped, **kwargs)
        return [t.hostname for t in picked], [t.hostname for t in skipped]

    def test_default_sets_aside_warning(self) -> None:
        picked, skipped = self._list()
        self.assertEqual(picked, [])
        self.assertEqual(sorted(skipped), ["off-box", "warn-box"])

    def test_read_only_keeps_warning(self) -> None:
        import config

        self.assertNotIn("warning", config.APPLIANCE_SKIP_STATUS_READONLY)
        self.assertIn("warning", config.APPLIANCE_SKIP_STATUS)
        picked, skipped = self._list(config.APPLIANCE_SKIP_STATUS_READONLY)
        self.assertEqual(picked, ["warn-box"])
        self.assertEqual(skipped, ["off-box"])

    def test_select_appliances_passes_list_only_when_set(self) -> None:
        seen = []

        class _Client:
            """Records the keyword arguments list_targets gets."""
            fallback_ip = ""
            fqdn = "ctrl.example.com"

            def list_targets(self, **kwargs):
                seen.append(kwargs)
                return [Target(appliance_id="a1", hostname="a1", collective=1)]

        with mock.patch("builtins.input", lambda *_: ""), mock.patch("sys.stdout", io.StringIO()):
            run.select_appliances({1: _Client()}, step="[2/3]")
            run.select_appliances({1: _Client()}, step="[2/3]", skip_status=("offline",))
        self.assertNotIn("skip_status", seen[0])
        self.assertEqual(seen[1]["skip_status"], ("offline",))

    def test_walk_uses_read_only_list(self) -> None:
        with open(os.path.join(ROOT, "app", "tools", "snmp_walk.py"), encoding="utf-8") as fh:
            self.assertIn("skip_status=APPLIANCE_SKIP_STATUS_READONLY", fh.read())


class SharedNamesTests(unittest.TestCase):
    """Both prompts take the same names; an appliance called s100 is not a skipped-box pick; typed text is echoed."""

    def test_include_prompt_takes_hostname_and_n_hostname(self) -> None:
        boxes = [Target(appliance_id="id-a", hostname="IM2-I-APGTC-01V", ssh_fqdn="a.example.com", collective=1,
                        health="warning"),
                 Target(appliance_id="id-b", hostname="NB3-C-APGTC-01b", ssh_fqdn="b.example.com", collective=2,
                        health="warning")]
        self.assertEqual(_offer(boxes, ["+im2-i-apgtc-01v", "y"])[0], ["id-a"])
        self.assertEqual(_offer(boxes, ["+2.NB3-C-APGTC-01b", "y"])[0], ["id-b"])

    def test_hostname_like_s_token_is_an_appliance(self) -> None:
        from core import inventory

        rows = [Target(appliance_id="a1", hostname="s100", collective=1), Target(appliance_id="a2", hostname="a2")]
        got = {}
        with mock.patch("builtins.input", lambda *_: "+s100"), mock.patch("sys.stdout", io.StringIO()):
            picked = inventory.prompt_exclusions(rows, skipped_count=3, skipped_pick=got)
        self.assertEqual([t.appliance_id for t in picked], ["a1"])
        self.assertNotIn("raw", got)

    def test_typed_text_in_error(self) -> None:
        _picked, _out, err = _offer(_sick(3), ["-S40", ""])
        self.assertIn("Not a skipped box: -S40.", err)


class ZoneTests(unittest.TestCase):
    """A link-local zone must be a plain interface name at every host check."""

    BAD = ["fe80::1%eth0\nx", "fe80::1%\x1b[2J", "fe80::1%\u202eabc", "fe80::1%" + "a" * 16, "fe80::1%a b",
           "[fe80::1%a;b]"]

    def test_host_check(self) -> None:
        from core import checks

        for good in ("fe80::1%eth0", "[fe80::1%12]", "fe80::1%ens192.10", "192.0.2.1", "ntp.example.com"):
            self.assertTrue(checks.is_valid_host(good), good)
        for bad in self.BAD:
            self.assertFalse(checks.is_valid_host(bad), repr(bad))

    def test_allowed_sources_row(self) -> None:
        from core import checks

        self.assertEqual(checks.normalize_allow_source({"address": "fe80::1%eth0", "netmask": 64})["address"],
                         "fe80::1%eth0")
        for bad in self.BAD:
            with self.assertRaises(ValueError, msg=repr(bad)):
                checks.normalize_allow_source({"address": bad, "netmask": 64})

    def test_ntp_prompt_asks_again(self) -> None:
        from core import prompts

        answers = iter(["fe80::1%\x1b[2J", "ntp.example.com", "", "", ""])
        err = io.StringIO()
        with mock.patch.object(prompts, "resolve_ntp_servers", lambda *a: []), \
                mock.patch("builtins.input", lambda *_: next(answers)), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err):
            servers = prompts.ensure_ntp_servers({"index": 1}, {})
        self.assertEqual([r["hostname"] for r in servers], ["ntp.example.com"])
        self.assertIn("Enter an IP address or an FQDN", err.getvalue())


if __name__ == "__main__":
    unittest.main()
