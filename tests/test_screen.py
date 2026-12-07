"""Full-screen menus: when a menu page clears the window, holds, and start-up notices."""
import io
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "app"))

from core import screen  # noqa: E402

CLEAR = "\033[2J\033[H"


class _Tty(io.StringIO):
    """A stream that says it is a terminal."""

    def isatty(self) -> bool:
        return True


class ScreenTests(unittest.TestCase):
    """page(), hold() and the conditions that turn clearing off."""

    def setUp(self) -> None:
        screen._last_page = ""
        screen._held = False
        screen._notices.clear()
        screen._standing.clear()
        screen._standing_shown = False
        screen._vt_ok = True

    def _draw(self, key: str, **kw) -> str:
        """Run page(key) on a terminal stdout with clearing allowed; return what was written."""
        import config

        out = _Tty()
        with mock.patch.object(config, "MENU_CLEAR_SCREEN", True), \
                mock.patch.object(config, "DEBUG", False), \
                mock.patch("sys.stdout", out), mock.patch("sys.stdin", _Tty()):
            screen.page(key, **kw)
        return out.getvalue()

    def test_new_page_clears_same_page_does_not(self) -> None:
        self.assertEqual(self._draw("creds:top"), CLEAR)
        self.assertEqual(self._draw("creds:top"), "")
        self.assertEqual(self._draw("creds:Global defaults"), CLEAR)

    def test_main_menu_always_clears(self) -> None:
        self.assertEqual(self._draw("main", always=True), CLEAR)
        self.assertEqual(self._draw("main", always=True), CLEAR)

    def test_hold_skips_one_clear(self) -> None:
        screen.hold()
        self.assertEqual(self._draw("main", always=True), "")
        self.assertEqual(self._draw("main", always=True), CLEAR)

    def test_leave_pages_makes_the_next_page_a_move(self) -> None:
        self._draw("creds:top")
        screen.leave_pages()
        self.assertEqual(self._draw("creds:top"), CLEAR)

    def test_off_with_debug_setting_redirect_or_no_escape_codes(self) -> None:
        import config

        cases = (
            dict(MENU_CLEAR_SCREEN=False, DEBUG=False, out=_Tty(), vt=True),
            dict(MENU_CLEAR_SCREEN=True, DEBUG=True, out=_Tty(), vt=True),
            dict(MENU_CLEAR_SCREEN=True, DEBUG=False, out=io.StringIO(), vt=True),
            dict(MENU_CLEAR_SCREEN=True, DEBUG=False, out=_Tty(), vt=False),
        )
        for case in cases:
            screen._last_page = ""
            screen._vt_ok = case["vt"]
            with mock.patch.object(config, "MENU_CLEAR_SCREEN", case["MENU_CLEAR_SCREEN"]), \
                    mock.patch.object(config, "DEBUG", case["DEBUG"]), \
                    mock.patch("sys.stdout", case["out"]), mock.patch("sys.stdin", _Tty()):
                screen.page("main", always=True)
            self.assertEqual(case["out"].getvalue(), "", case)

    def test_notices_kept_then_printed_once(self) -> None:
        screen.notice("first")
        screen.notice("second")
        with mock.patch("sys.stderr", io.StringIO()) as err:
            screen.flush_notices()
            screen.flush_notices()
        self.assertEqual(err.getvalue(), "WARNING: first\nWARNING: second\n")

    def test_standing_warning_after_every_clear_once_otherwise(self) -> None:
        screen.notice("old python", standing=True)
        with mock.patch("sys.stderr", io.StringIO()) as err:
            screen.flush_notices(cleared=False)
            screen.flush_notices(cleared=False)
        self.assertEqual(err.getvalue().count("old python"), 1)
        with mock.patch("sys.stderr", io.StringIO()) as err:
            screen.flush_notices(cleared=True)
            screen.flush_notices(cleared=True)
        self.assertEqual(err.getvalue().count("old python"), 2)

    def test_page_says_whether_it_cleared(self) -> None:
        import config

        with mock.patch.object(config, "MENU_CLEAR_SCREEN", True), mock.patch.object(config, "DEBUG", False), \
                mock.patch("sys.stdout", _Tty()), mock.patch("sys.stdin", _Tty()):
            self.assertTrue(screen.page("main", always=True))
            screen.hold()
            self.assertFalse(screen.page("main", always=True))


class MenuWiringTests(unittest.TestCase):
    """The setting is in config.py and menu S; the header shows the version; start-up warnings wait for the menu."""

    def test_setting_present_and_editable(self) -> None:
        import config
        from tools import settings

        self.assertTrue(config.MENU_CLEAR_SCREEN)
        self.assertIn("MENU_CLEAR_SCREEN", [name for name, _t, _h in settings.EDITABLE])

    def test_python_warning_waits_for_the_menu(self) -> None:
        from core import pycheck

        screen._standing.clear()
        with mock.patch.object(pycheck, "python_problems", lambda *a, **k: ([], ["old python"])), \
                mock.patch("sys.stderr", io.StringIO()) as err:
            pycheck.check_python(release=False)
        self.assertEqual(err.getvalue(), "")
        self.assertEqual(screen._standing, ["old python"])
        screen._standing.clear()

    def test_version_in_header(self) -> None:
        import main

        with mock.patch("builtins.open", mock.mock_open(read_data="2.1.1\n")):
            self.assertEqual(main._version(), "2.1.1")
        with mock.patch("builtins.open", mock.Mock(side_effect=OSError)):
            self.assertEqual(main._version(), "(source)")


if __name__ == "__main__":
    unittest.main()
