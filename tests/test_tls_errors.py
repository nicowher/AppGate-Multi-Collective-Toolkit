"""Controller certificate failures: the right code and the real cause; INSECURE_API in a release zip."""
import io
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "app"))

from api import appgate  # noqa: E402
import requests  # noqa: E402

UNTRUSTED = ("HTTPSConnectionPool(host='ctrl.example.com', port=8443): Max retries exceeded (Caused by SSLError("
             "SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: "
             "self-signed certificate in certificate chain (_ssl.c:1085)')))")
WEAK = ("HTTPSConnectionPool(host='ctrl.example.com', port=8443): (Caused by SSLError(SSLCertVerificationError(1, "
        "'[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: EE certificate key too weak (_ssl.c:1085)')))")


class ClassifyTests(unittest.TestCase):
    """Each OpenSSL text maps to one cause."""

    def test_kinds(self) -> None:
        self.assertTrue(appgate._cert_key_too_weak(WEAK))
        self.assertFalse(appgate._cert_key_too_weak(UNTRUSTED))
        self.assertTrue(appgate._cert_untrusted(UNTRUSTED))
        self.assertTrue(appgate._cert_untrusted("unable to get local issuer certificate"))
        self.assertFalse(appgate._cert_untrusted(WEAK))

    def test_cnsa_refusal_knows_key_too_weak(self) -> None:
        from api import tls

        with mock.patch.object(tls, "cnsa_strict", lambda: True):
            self.assertTrue(tls._cnsa_tls_refused(Exception(WEAK)))


class LoginTlsTests(unittest.TestCase):
    """The login loop raises ControllerTlsError naming the cause; nothing is sent."""

    def _client(self):
        client = appgate.AppGateClient.__new__(appgate.AppGateClient)
        client.fqdn = "ctrl.example.com"
        client.fallback_ip = "192.0.2.10"
        client.endpoints = ["ctrl.example.com", "192.0.2.10"]
        client.provider = "local"
        client.headers = {}
        client._ca_bundle = ""
        client._login_id_field = "machineId"
        client.machine_id = "00000000-0000-0000-0000-000000000000"
        client.api_version = "24"
        client._logout_registered = True
        client.base_url = "https://ctrl.example.com:8443/admin"
        return client

    def _login(self, error_text, presented=("ctrl.example.com", "IM2-I-ROOTCA"), ca_name="Appgate SDP CA",
               strict=False, key=None):
        client = self._client()
        post = mock.Mock(side_effect=requests.exceptions.SSLError(error_text))
        http = mock.Mock(post=post)
        patches = [
            mock.patch.object(appgate, "insecure_api_enabled", lambda: False),
            mock.patch.object(appgate, "require_ca_file", lambda host: "/certs/AppGate_SDP_ctrl.example.com_CA.cer"),
            mock.patch.object(appgate, "_http", lambda: http),
            mock.patch.object(appgate, "cnsa_strict", lambda: strict),
            mock.patch.object(appgate, "_presented_certificate", lambda host: presented),
            mock.patch.object(appgate, "_ca_file_subject", lambda path: ca_name),
            mock.patch.object(appgate.AppGateClient, "_use_controller_api_version", lambda self: None),
            mock.patch.object(appgate.AppGateClient, "_identity_provider_names", lambda self: []),
            mock.patch.object(appgate.AppGateClient, "_set_endpoint", lambda self, host: None),
            mock.patch.object(appgate.AppGateClient, "_login_payload", lambda self, u, p, prov: {}),
            mock.patch.object(appgate.AppGateClient, "_peer_tls",
                              mock.Mock(side_effect=OSError("probe refused"))),
            mock.patch.object(appgate.AppGateClient, "_peer_tls_unverified",
                              (lambda self, host: key) if key else mock.Mock(side_effect=OSError("x"))),
            mock.patch("sys.stderr", io.StringIO()),
        ]
        for p in patches:
            p.start()
        try:
            client.login("user", "secret")
        finally:
            for p in reversed(patches):
                p.stop()

    def test_wrong_ca_is_e06_naming_both(self) -> None:
        with self.assertRaises(appgate.ControllerTlsError) as stop:
            self._login(UNTRUSTED)
        err = stop.exception
        self.assertEqual(err.code, "E06")
        self.assertIn("IM2-I-ROOTCA", str(err))
        self.assertIn("Appgate SDP CA", str(err))
        self.assertIn("No password was sent", str(err))
        self.assertIn("re-signing", err.hint)
        self.assertNotIn("password", err.hint.lower())

    def test_weak_key_is_e18_with_the_key(self) -> None:
        with self.assertRaises(appgate.ControllerTlsError) as stop:
            self._login(WEAK, strict=True, key={"kind": "RSA", "size": 2048})
        err = stop.exception
        self.assertEqual(err.code, "E18")
        self.assertIn("RSA 2048", str(err))
        self.assertIn("CNSA", str(err))
        self.assertIn("CNSA_STRICT", err.hint)

    def test_weak_key_without_cnsa_names_the_host_policy(self) -> None:
        with self.assertRaises(appgate.ControllerTlsError) as stop:
            self._login(WEAK, strict=False, key={"kind": "RSA", "size": 2048})
        self.assertIn("crypto policy", stop.exception.hint)


class CallerTests(unittest.TestCase):
    """Menu C's API test prints the certificate error with its own code, not E02."""

    def test_api_test_prints_e06(self) -> None:
        from tools.credentials.login_check import LoginCheck

        err = appgate.ControllerTlsError("port 8443 presents a certificate issued by IM2-I-ROOTCA", "E06", "Put the root")
        eff = {"fqdn": "ctrl.example.com", "agip": "", "api_username": "u", "api_password": "p", "ntp_servers": []}
        with mock.patch("api.appgate.AppGateClient", mock.Mock(side_effect=err)), \
                mock.patch("sys.stderr", io.StringIO()) as out:
            self.assertFalse(LoginCheck()._test_api(eff))
        self.assertIn("E06", out.getvalue())
        self.assertNotIn("E02", out.getvalue())


class InsecureApiReleaseTests(unittest.TestCase):
    """INSECURE_API works in a release zip, with a standing warning and a report note."""

    def test_enabled_in_a_release(self) -> None:
        import config

        # A release zip (vendor/RELEASE present) no longer matters: the setting alone decides.
        with mock.patch.object(config, "INSECURE_API", True), \
                mock.patch("os.path.isfile", lambda p: True):
            self.assertTrue(config.insecure_api_enabled())
        with mock.patch.object(config, "INSECURE_API", False):
            self.assertFalse(config.insecure_api_enabled())

    def test_standing_warning_and_report_note(self) -> None:
        import config
        import main
        from core import reports, screen

        screen._standing.clear()
        with mock.patch.object(config, "INSECURE_API", True):
            main._warn_insecure_api()
        self.assertTrue(any("INSECURE_API is on" in t for t in screen._standing))
        screen._standing.clear()
        written = []
        with mock.patch.object(config, "INSECURE_API", True), \
                mock.patch.object(reports, "WRITE_RUN_REPORT", False), \
                mock.patch.object(reports.json, "dumps", lambda payload, indent: written.append(payload) or "{}"):
            reports.write_json_report("run", {"script": "x"})
        self.assertTrue(written[0].get("insecure_api"))


if __name__ == "__main__":
    unittest.main()
