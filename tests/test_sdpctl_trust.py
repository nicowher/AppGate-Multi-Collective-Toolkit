"""The sdpctl port (api/sdpctl_trust.py) and API_TRUST_SYSTEM_STORE wiring."""
import datetime
import io
import os
import ssl
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "app"))
sys.path.append(os.path.join(ROOT, "app", "vendor", "site"))

from api import sdpctl_trust  # noqa: E402


def _ca_cert():
    """A self-signed test CA (P-384), as an x509 object."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Root CA")])
    now = datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(4242).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA384()))


class ReadPemFileTests(unittest.TestCase):
    """read_pem_file follows sdpctl ReadPemFile: first PEM block, else DER; sdpctl's messages."""

    def test_pem_and_der(self) -> None:
        from cryptography.hazmat.primitives.serialization import Encoding

        cert = _ca_cert()
        with tempfile.TemporaryDirectory() as tmp:
            pem = os.path.join(tmp, "ca.pem")
            der = os.path.join(tmp, "ca.cer")
            with open(pem, "wb") as fh:
                fh.write(b"leading text\n" + cert.public_bytes(Encoding.PEM) + cert.public_bytes(Encoding.PEM))
            with open(der, "wb") as fh:
                fh.write(cert.public_bytes(Encoding.DER))
            self.assertEqual(sdpctl_trust.read_pem_file(pem).serial_number, 4242)
            self.assertEqual(sdpctl_trust.read_pem_file(der).serial_number, 4242)

    def test_errors_use_sdpctl_wording(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, "does not exist"):
                sdpctl_trust.read_pem_file(os.path.join(tmp, "missing.pem"))
            with self.assertRaisesRegex(ValueError, "is a directory, not a file"):
                sdpctl_trust.read_pem_file(tmp)
            junk = os.path.join(tmp, "junk.cer")
            with open(junk, "wb") as fh:
                fh.write(b"not a certificate")
            with self.assertRaisesRegex(ValueError, "failed to parse certificate"):
                sdpctl_trust.read_pem_file(junk)


class CertificateDetailsTests(unittest.TestCase):
    """certificate_details prints the same fields as sdpctl CertificateDetails."""

    def test_fields(self) -> None:
        text = sdpctl_trust.certificate_details(_ca_cert())
        for label in ("[Subject]", "[Issuer]", "[Serial Number]", "[Not Before]", "[Not After]",
                      "[Thumbprint SHA-1]", "[Thumbprint SHA-256]"):
            self.assertIn(label, text)
        self.assertIn("\tTest Root CA", text)
        self.assertIn("\t4242", text)
        sha256 = text.split("[Thumbprint SHA-256]\n\t")[1].strip()
        self.assertEqual(len(sha256.split(":")), 32)
        self.assertEqual(sha256, sha256.upper())


class TransportContextTests(unittest.TestCase):
    """http_transport_context follows sdpctl httpTransport: system pool, then the CA file; insecure skips checks."""

    def test_system_roots_then_ca_file(self) -> None:
        calls = []
        ctx = mock.Mock(spec=ssl.SSLContext)
        ctx.load_default_certs.side_effect = lambda *a: calls.append("system")
        ctx.load_verify_locations.side_effect = lambda cafile=None, **k: calls.append(("file", cafile))
        sdpctl_trust.http_transport_context("/certs/ca.pem", False, base=ctx)
        self.assertEqual(calls, ["system", ("file", "/certs/ca.pem")])

    def test_no_file_uses_system_roots_only(self) -> None:
        ctx = mock.Mock(spec=ssl.SSLContext)
        sdpctl_trust.http_transport_context(None, False, base=ctx)
        ctx.load_default_certs.assert_called_once()
        ctx.load_verify_locations.assert_not_called()

    def test_system_pool_failure_goes_on(self) -> None:
        ctx = mock.Mock(spec=ssl.SSLContext)
        ctx.load_default_certs.side_effect = ssl.SSLError("no system store")
        sdpctl_trust.http_transport_context("/certs/ca.pem", False, base=ctx)
        ctx.load_verify_locations.assert_called_once()

    def test_insecure_skips_checks(self) -> None:
        ctx = sdpctl_trust.http_transport_context(None, True)
        self.assertEqual(ctx.verify_mode, ssl.CERT_NONE)
        self.assertFalse(ctx.check_hostname)

    def test_default_context_checks_hostname(self) -> None:
        ctx = sdpctl_trust.http_transport_context(None, False)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        self.assertGreaterEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)


class WiringTests(unittest.TestCase):
    """The setting switches the toolkit's TLS to the sdpctl port; the CA file becomes optional."""

    def setUp(self) -> None:
        from api import tls

        tls._cnsa_contexts.clear()

    def test_contexts_use_the_port_when_on(self) -> None:
        import config
        from api import tls

        with mock.patch.object(config, "API_TRUST_SYSTEM_STORE", True), \
                mock.patch.object(tls, "cnsa_strict", lambda: False), \
                mock.patch("api.sdpctl_trust.http_transport_context", return_value="ctx") as port:
            self.assertEqual(tls._cnsa_context_for("/certs/ca.pem"), "ctx")
        port.assert_called_once()
        self.assertEqual(port.call_args.args[0], "/certs/ca.pem")

    def test_pinned_only_when_off(self) -> None:
        import config
        from api import tls

        with mock.patch.object(config, "API_TRUST_SYSTEM_STORE", False), \
                mock.patch.object(tls, "cnsa_strict", lambda: True), \
                mock.patch("api.sdpctl_trust.http_transport_context") as port:
            with self.assertRaises((FileNotFoundError, OSError, ssl.SSLError)):
                tls._cnsa_context_for(os.path.join(tempfile.gettempdir(), "no-such-ca.pem"))
        port.assert_not_called()

    def test_session_used_without_cnsa_when_on(self) -> None:
        import config
        from api import tls

        with mock.patch.object(config, "API_TRUST_SYSTEM_STORE", True), \
                mock.patch.object(tls, "cnsa_strict", lambda: False):
            self.assertIsNot(tls._http_inner(), tls.requests)
        with mock.patch.object(config, "API_TRUST_SYSTEM_STORE", False), \
                mock.patch.object(tls, "cnsa_strict", lambda: False):
            self.assertIs(tls._http_inner(), tls.requests)

    def test_verify_true_without_a_ca_file(self) -> None:
        from api import appgate

        client = appgate.AppGateClient.__new__(appgate.AppGateClient)
        client._ca_bundle = ""
        with mock.patch.object(appgate, "insecure_api_enabled", lambda: False), \
                mock.patch.object(appgate, "trust_system_store", lambda: True):
            self.assertIs(client._verify(), True)
        with mock.patch.object(appgate, "insecure_api_enabled", lambda: False), \
                mock.patch.object(appgate, "trust_system_store", lambda: False):
            with self.assertRaises(appgate.CaPinError):
                client._verify()

    def test_warning_and_report_note(self) -> None:
        import config
        import main
        from core import reports, screen

        screen._standing.clear()
        with mock.patch.object(config, "API_TRUST_SYSTEM_STORE", True), mock.patch.object(config, "INSECURE_API", False):
            main._warn_insecure_api()
        self.assertTrue(any("API_TRUST_SYSTEM_STORE is on" in t for t in screen._standing))
        screen._standing.clear()
        written = []
        with mock.patch.object(config, "API_TRUST_SYSTEM_STORE", True), \
                mock.patch.object(reports, "WRITE_RUN_REPORT", False), \
                mock.patch.object(reports.json, "dumps", lambda payload, indent: written.append(payload) or "{}"):
            reports.write_json_report("run", {"script": "x"})
        self.assertTrue(written[0].get("api_trust_system_store"))

    def test_menu_s_lists_it(self) -> None:
        from tools import settings

        self.assertIn("API_TRUST_SYSTEM_STORE", [n for n, _t, _h in settings.EDITABLE])
        self.assertIn("API_TRUST_SYSTEM_STORE", settings._OFF_IN_PRODUCTION)


if __name__ == "__main__":
    unittest.main()
