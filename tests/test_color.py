"""Console color: plain text when color is off, the right colors when it is on.

Color must never change the words: logs, redirected output and NO_COLOR runs
are compared and searched as plain text. No network, no credentials.
"""
import io
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

from core import color  # noqa: E402


class _Tty(io.StringIO):
    """A text buffer that says it is a terminal, so color is enabled."""

    def isatty(self) -> bool:
        """Pretend to be a console."""
        return True


class LineColorTests(unittest.TestCase):
    """LineColorStream colors whole lines by prefix only on a terminal."""

    def test_plain_when_not_a_terminal(self) -> None:
        """A non-terminal stream gets the exact text, byte for byte."""
        buf = io.StringIO()
        stream = color.LineColorStream(buf)
        text = "WARNING: x\n      DEBUG y\nNote: z\n      Details: E17 w\nplain\n"
        stream.write(text)
        self.assertEqual(buf.getvalue(), text)

    def test_plain_with_no_color(self) -> None:
        """NO_COLOR turns it off even on a terminal."""
        buf = _Tty()
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}):
            color.LineColorStream(buf).write("WARNING: x\n")
        self.assertEqual(buf.getvalue(), "WARNING: x\n")

    def test_prefixes_colored_on_terminal(self) -> None:
        """WARNING yellow, DEBUG dim, indentation kept, other lines untouched, the words unchanged."""
        buf = _Tty()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NO_COLOR", None)
            stream = color.LineColorStream(buf)
            stream.write("WARNING: x\n")
            stream.write("      DEBUG y\n")
            stream.write("plain\n")
        out = buf.getvalue()
        self.assertIn(color.YELLOW + "WARNING: x" + color.RESET, out)
        self.assertIn("      " + color.DIM + "DEBUG y" + color.RESET, out)
        self.assertIn("\nplain\n", out)
        self.assertEqual(out.replace(color.BOLD, "").replace(color.YELLOW, "").replace(color.DIM, "").replace(color.RESET, ""),
                         "WARNING: x\n      DEBUG y\nplain\n")

    def test_mid_line_prefix_not_colored(self) -> None:
        """A prefix that does not start a line (print's text then newline) is not treated as a new line."""
        buf = _Tty()
        os.environ.pop("NO_COLOR", None)
        stream = color.LineColorStream(buf)
        stream.write("Select: ")
        stream.write("DEBUG typed\n")
        self.assertEqual(buf.getvalue(), "Select: DEBUG typed\n")

    def test_health_labels(self) -> None:
        """Health colors by meaning; an unknown label is returned unchanged."""
        tty = _Tty()
        os.environ.pop("NO_COLOR", None)
        self.assertIn(color.GREEN, color.health("healthy", stream=tty))
        self.assertIn(color.YELLOW, color.health("warning", stream=tty))
        self.assertIn(color.RED, color.health("offline", stream=tty))
        self.assertEqual(color.health("something", stream=tty), "something")
        self.assertEqual(color.health("healthy", stream=io.StringIO()), "healthy")


if __name__ == "__main__":
    unittest.main()
