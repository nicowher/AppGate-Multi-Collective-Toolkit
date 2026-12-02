"""Small fixes: null snmpServer, cleaned walk reasons, menu 3 reason, FQDN prompt, EOF in a tool.

Local only; nothing is contacted.
"""
import io
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "app"))


class NullSnmpServerTests(unittest.TestCase):
    """A GET with "snmpServer": null reads as an empty snmpd.conf instead of raising."""

    def test_null_reads_empty(self) -> None:
        from api.snmp import SnmpMixin

        appliance = {"id": "a1", "snmpServer": None}
        self.assertEqual(SnmpMixin._snmpd_conf(appliance), "")
        self.assertEqual(SnmpMixin._snmpd_lines_without_engine_pins(appliance), [])
        self.assertEqual(SnmpMixin._snmpd_conf({"snmpServer": {"snmpd.conf": "x"}}), "x")


class WalkReasonCleanTests(unittest.TestCase):
    """The walk reason carries no escape or control characters to the console."""

    def test_escape_removed(self) -> None:
        from core.snmp_validate import describe_walk_error

        out = describe_walk_error("SNMP walk (pysnmp): bad\x1b[2Jthing\x07")
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)


class AcasReasonTests(unittest.TestCase):
    """Menu 3 gives the cz-configd reason for both harden messages."""

    def test_czconfigd_messages(self) -> None:
        from tools import acas

        for text in ("cz-configd was not active 60 s after harden", "cz-configd failed after harden"):
            with mock.patch.object(acas, "fail_box") as fb:
                acas._fail(object(), text)
            self.assertIn("cz-configd did not come back", fb.call_args[0][1])


class FqdnPromptTests(unittest.TestCase):
    """The FQDN prompt brackets match with and without a current value."""

    def test_brackets(self) -> None:
        from tools.credentials import pages_collectives as pc

        seen = []

        class Page(pc.CollectivePages):
            doc: dict = {}

            def _rows(self):
                return []

        def fake_ask(prompt):
            seen.append(prompt)
            return "b"

        with mock.patch.object(pc, "_ask", fake_ask), mock.patch("sys.stdout", io.StringIO()):
            Page()._ask_fqdn("ctrl.example.com", None)
            Page()._ask_fqdn("", None)
        self.assertEqual(seen[0], "      Controller FQDN [ctrl.example.com] (Enter or B keeps): ")
        self.assertEqual(seen[1], "      Controller FQDN [Enter or B cancels]: ")


class EofTests(unittest.TestCase):
    """Closed input in a tool says so instead of a bare "Error:"."""

    def test_run_tool_eof(self) -> None:
        from core import utils

        def tool():
            raise EOFError()

        err = io.StringIO()
        with mock.patch("sys.stderr", err), self.assertRaises(SystemExit):
            utils.run_tool(tool)
        self.assertIn("Input closed", err.getvalue())


if __name__ == "__main__":
    unittest.main()
