"""RHEL / STIG host problems: refused or missing package files, test login and menu C surviving a stop."""
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "app"))

from core import vendor  # noqa: E402


class LoadFailureTests(unittest.TestCase):
    """The hint follows the cause; local file errors are told apart from network errors."""

    def test_refused_file_names_fapolicyd_and_noexec(self) -> None:
        refused = ImportError("_rust.abi3.so: cannot open shared object file: Operation not permitted")
        hint = vendor.load_failure_hint(refused)
        self.assertIn("fapolicyd", hint)
        self.assertIn("noexec", hint)
        self.assertNotIn("menu D", hint)
        perm = PermissionError(1, "Operation not permitted", "requests/certs.py")
        self.assertIn("fapolicyd", vendor.load_failure_hint(perm))

    def test_missing_file_and_wrong_build(self) -> None:
        missing = FileNotFoundError(2, "No such file or directory", "requests/certs.py")
        self.assertIn("missing", vendor.load_failure_hint(missing))
        self.assertIn("menu D", vendor.load_failure_hint(ImportError("No module named '_cffi_backend'")))

    def test_local_error_versus_network_error(self) -> None:
        self.assertTrue(vendor.is_local_load_error(PermissionError(1, "Operation not permitted", "x.py")))
        self.assertTrue(vendor.is_local_load_error(ImportError("cannot import name 'certs'")))
        self.assertFalse(vendor.is_local_load_error(ConnectionError("Could not reach the Controller")))
        self.assertFalse(vendor.is_local_load_error(OSError("timed out")))

    def test_ensure_package_reports_the_first_error(self) -> None:
        """The caller's first error is shown, not the "circular import" of a second try; half-loaded modules are dropped."""
        first = PermissionError(1, "Operation not permitted", "/opt/t/app/vendor/site/requests/certs.py")
        sys.modules["fakepkg_half"] = object()
        sys.modules["fakepkg_half.sub"] = object()
        dropped = []
        real_import = vendor.importlib.import_module

        def again(name):
            dropped.append("fakepkg_half" not in sys.modules and "fakepkg_half.sub" not in sys.modules)
            raise ImportError("cannot import name 'certs' from partially initialized module (circular import)")

        with mock.patch("sys.stderr", io.StringIO()) as err, \
                mock.patch.object(vendor, "ensure_vendor_site", lambda: None), \
                mock.patch.object(vendor.importlib.util, "find_spec", lambda name: object()), \
                mock.patch.object(vendor.importlib, "import_module", again):
            with self.assertRaises(SystemExit):
                vendor.ensure_package("fakepkg", "fakepkg_half", cause=first)
        self.assertEqual(dropped, [True])
        self.assertIn("certs.py", err.getvalue())
        self.assertNotIn("circular import", err.getvalue())
        self.assertIn("fapolicyd", err.getvalue())
        self.assertIs(vendor.importlib.import_module, real_import)


class MissingVendorFileTests(unittest.TestCase):
    """vendor_missing_files reads each package's RECORD."""

    def test_names_a_missing_file(self) -> None:
        with tempfile.TemporaryDirectory() as site:
            os.makedirs(os.path.join(site, "requests"))
            os.makedirs(os.path.join(site, "requests-2.34.2.dist-info"))
            open(os.path.join(site, "requests", "__init__.py"), "w").close()
            with open(os.path.join(site, "requests-2.34.2.dist-info", "RECORD"), "w", encoding="utf-8") as fh:
                fh.write("requests/__init__.py,sha256=x,1\nrequests/certs.py,sha256=y,2\n"
                         "requests-2.34.2.dist-info/RECORD,,\nrequests/__pycache__/x.pyc,,\n../../bin/tool,,\n")
            with mock.patch.object(vendor, "VENDOR_SITE", site):
                self.assertEqual(vendor.vendor_missing_files(), ["requests/certs.py"])

    def test_no_site_is_quiet(self) -> None:
        with mock.patch.object(vendor, "VENDOR_SITE", os.path.join(tempfile.gettempdir(), "no-such-site-dir")):
            self.assertEqual(vendor.vendor_missing_files(), [])


class TestLoginSurvivesTests(unittest.TestCase):
    """Menu C's test login turns a stop or a local file error into a failed test, not the end of menu C."""

    def _checker(self):
        from tools.credentials.login_check import LoginCheck

        return LoginCheck()

    def _eff(self) -> dict:
        return {"fqdn": "ctrl.example.com", "agip": "192.0.2.10", "api_username": "u", "api_password": "p",
                "ssh_username": "cz", "ssh_password": "p", "ntp_servers": []}

    def test_api_test_exit_is_a_failed_test(self) -> None:
        with mock.patch("api.appgate.AppGateClient", mock.Mock(side_effect=SystemExit(1))), \
                mock.patch("sys.stderr", io.StringIO()):
            self.assertFalse(self._checker()._test_api(self._eff()))

    def test_api_test_kill_still_exits(self) -> None:
        with mock.patch("api.appgate.AppGateClient", mock.Mock(side_effect=SystemExit(143))):
            with self.assertRaises(SystemExit):
                self._checker()._test_api(self._eff())

    def test_local_file_error_is_e15_not_e02(self) -> None:
        refused = PermissionError(1, "Operation not permitted", "/opt/t/app/vendor/site/requests/certs.py")
        with mock.patch("api.appgate.AppGateClient", mock.Mock(side_effect=refused)), \
                mock.patch("sys.stderr", io.StringIO()) as err:
            self.assertFalse(self._checker()._test_api(self._eff()))
        self.assertIn("E15", err.getvalue())
        self.assertNotIn("E02", err.getvalue())
        self.assertIn("Nothing was sent", err.getvalue())

    def test_ssh_test_exit_is_a_failed_test(self) -> None:
        with mock.patch("ssh.prime.prime_target_host_keys", mock.Mock(side_effect=SystemExit(1))), \
                mock.patch("sys.stderr", io.StringIO()):
            self.assertFalse(self._checker()._test_ssh(1, self._eff()))


class MenuCKeepsEditsTests(unittest.TestCase):
    """A step that exits inside menu C keeps the editor and its unsaved edits."""

    def test_exit_inside_a_step_returns_to_the_menu(self) -> None:
        from tools import credentials_editor as ce

        ed = ce.CredentialsEditor.__new__(ce.CredentialsEditor)
        ed.doc = {"collectives": []}
        ed.renamed = []
        ed.changes = lambda: ["changed ssh_username"]
        answers = iter(["2", "q"])
        quit_asked = []

        def pick(prompt, choices):
            return next(answers)

        def collectives_page():
            raise SystemExit(1)

        ed.collectives_page = collectives_page
        with mock.patch.object(ce, "_pick", pick), \
                mock.patch.object(ce, "prompt_yes", lambda *a, **k: quit_asked.append(True) or True), \
                mock.patch("sys.stdout", io.StringIO()) as out:
            self.assertFalse(ed.run())
        self.assertIn("unsaved change(s) are kept", out.getvalue())
        self.assertEqual(quit_asked, [True])

    def test_kill_inside_a_step_still_exits(self) -> None:
        from tools import credentials_editor as ce

        ed = ce.CredentialsEditor.__new__(ce.CredentialsEditor)
        ed.doc = {"collectives": []}
        ed.renamed = []
        ed.changes = lambda: []
        ed.collectives_page = mock.Mock(side_effect=SystemExit(143))
        with mock.patch.object(ce, "_pick", lambda p, c: "2"), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(SystemExit):
                ed.run()


class LauncherTests(unittest.TestCase):
    """The shell launchers try the versioned Pythons before plain python3, and the Linux one writes no caches."""

    def test_shell_launchers(self) -> None:
        # A release zip ships only its own OS's launcher, so a missing one is skipped.
        present = [n for n in ("MultiCollectiveToolkit-Linux.sh", "MultiCollectiveToolkit-macOS.command")
                   if os.path.isfile(os.path.join(ROOT, n))]
        if not present:
            self.skipTest("no shell launcher in this copy (Windows release zip)")
        for name in present:
            with open(os.path.join(ROOT, name), encoding="utf-8", newline="") as fh:
                text = fh.read()
            self.assertIn("for v in 3.15 3.14 3.13 3.12 3.11", text, name)
            self.assertLess(text.index("python$v"), text.index("PY=python3"), name)
            if name.endswith(".sh"):
                self.assertIn('"$PY" -B app/main.py', text)


if __name__ == "__main__":
    unittest.main()
