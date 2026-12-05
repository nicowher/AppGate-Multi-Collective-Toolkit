"""Controller API client: rights check, Check Status on 7.0, logout, extra rights, peer version.

Temporary files and scripted input only; no Controller or SSH host.
"""
import io
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "app"))

import config  # noqa: E402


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


class ApiClientTests(unittest.TestCase):
    """Logout endpoint, extra rights and the one peer-version rule."""

    def test_logout_posts_documented_endpoint(self) -> None:
        """POST /admin/authentication/logout with the token; the token leaves the headers."""
        import api.appgate as appgate

        calls = []

        class _Http:
            """Records the call."""

            @staticmethod
            def post(url, **kwargs):
                calls.append((url, kwargs["headers"].get("Authorization")))
                return type("R", (), {"status_code": 204})()

        client = appgate.AppGateClient("ctrl.example.com")
        client.headers["Authorization"] = "Bearer t"
        with mock.patch.object(appgate, "_http", lambda: _Http()), mock.patch.object(client, "_verify", lambda: True):
            client.logout()
        self.assertEqual(calls, [(client.base_url + "/authentication/logout", "Bearer t")])
        self.assertNotIn("Authorization", client.headers)

    def test_extra_privileges(self) -> None:
        """Change rights beyond Edit (and Check Status on 7.0) on Appliance are listed; View is not."""
        import api.appgate as appgate

        client = appgate.AppGateClient("ctrl.example.com", api_version="25")
        client.login_privileges = [
            {"type": "View", "target": "Policy"},
            {"type": "Edit", "target": "Appliance"},
            {"type": "Check Status", "target": "Appliance"},
            {"type": "Delete", "target": "Policy"},
            {"type": "All", "target": "All"},
        ]
        self.assertEqual(client.extra_privileges(), ["Delete on Policy", "All on All"])
        client.login_privileges = None
        self.assertEqual(client.extra_privileges(), [])

    def test_extra_rights_cleaned_and_quiet(self) -> None:
        """Escape text is cleaned, empty entries skipped, Check Status never listed (6.7 too)."""
        import api.appgate as appgate

        client = appgate.AppGateClient("ctrl.example.com", api_version="24")
        client.login_privileges = [
            {}, {"type": "", "target": "Policy"},
            {"type": "Check Status", "target": "Appliance"},
            {"type": "Delete\x1b[31m", "target": "Policy"},
        ]
        self.assertEqual(client.extra_privileges(), ["Delete on Policy"])

    def test_peer_major_one_rule(self) -> None:
        """Plain, dotted and unknown versions; the client and menu 5 use the same helper."""
        import api.appgate as appgate
        from core.utils import peer_major

        self.assertEqual([peer_major(v) for v in ("25", "25.1", " 24 ", "", None, "abc")], [25, 25, 24, 24, 24, 24])
        self.assertEqual(appgate.AppGateClient("ctrl.example.com", api_version="25.1")._peer_major(), 25)


if __name__ == "__main__":
    unittest.main()
