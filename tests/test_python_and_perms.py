"""Supported-Python check, vendor/site order in a release, private folders and the host-key store."""
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "app"))

from core import pycheck  # noqa: E402

_RANGE = dict(supported_min=(3, 11, 5), supported_max=(3, 15), recommended_min=(3, 14))


def _check(version, *, release=True, windows=True, gil=False, machine="AMD64", bits64=True):
    """python_problems with the supported range used by the release."""
    return pycheck.python_problems(version, gil_disabled=gil, machine=machine, is_64bit=bits64,
                                   is_windows=windows, release=release, openssl="OpenSSL 3.0.13", **_RANGE)


class PythonCheckTests(unittest.TestCase):
    """Which Pythons a release and a git clone accept, refuse or warn about."""

    def test_supported_and_recommended(self) -> None:
        self.assertEqual(_check((3, 14, 7)), ([], []))
        self.assertEqual(_check((3, 15, 2)), ([], []))

    def test_older_supported_warns_on_windows_only(self) -> None:
        errors, warnings = _check((3, 13, 9))
        self.assertEqual(errors, [])
        self.assertEqual(len(warnings), 1)
        self.assertIn("OpenSSL 3.0.13", warnings[0])
        self.assertIn("3.14 or newer", warnings[0])
        self.assertEqual(_check((3, 11, 9), windows=False), ([], []))

    def test_floor_needs_micro_version(self) -> None:
        self.assertTrue(_check((3, 11, 4))[0])
        self.assertFalse(_check((3, 11, 5))[0])
        self.assertTrue(_check((3, 10, 12), release=False)[0])

    def test_too_new_refused_in_release_warned_in_clone(self) -> None:
        self.assertTrue(_check((3, 16, 0))[0])
        errors, warnings = _check((3, 16, 0), release=False)
        self.assertEqual(errors, [])
        self.assertTrue(warnings)

    def test_free_threaded_32_bit_and_arm64_refused_in_release(self) -> None:
        self.assertTrue(_check((3, 14, 7), gil=True)[0])
        self.assertTrue(_check((3, 14, 7), bits64=False)[0])
        self.assertTrue(_check((3, 14, 7), machine="ARM64")[0])
        self.assertEqual(_check((3, 14, 7), machine="ARM64", release=False)[0], [])

    def test_check_python_exits_with_e15(self) -> None:
        err = io.StringIO()
        with mock.patch.object(pycheck.sys, "version_info", (3, 10, 1, "final", 0)), \
                mock.patch("sys.stderr", err):
            with self.assertRaises(SystemExit) as stop:
                pycheck.check_python(release=True)
        self.assertEqual(stop.exception.code, 1)
        self.assertIn("ERROR E15: Python 3.10.1 is too old", err.getvalue())


class VendorOrderTests(unittest.TestCase):
    """A release puts vendor/site ahead of the interpreter's packages; a clone keeps it last."""

    def test_release_first_clone_last(self) -> None:
        from core import vendor

        base = ["app", "stdlib", "site-packages"]
        for release, expect in ((True, 1), (False, 3)):
            with mock.patch.object(vendor.sys, "path", list(base)), \
                    mock.patch.object(vendor, "is_release", lambda r=release: r):
                vendor.add_vendor_site_to_path()
                self.assertEqual(vendor.sys.path.index(vendor.VENDOR_SITE), expect)
                self.assertEqual(vendor.sys.path.count(vendor.VENDOR_SITE), 1)

    def test_release_moves_an_appended_site_forward(self) -> None:
        from core import vendor

        with mock.patch.object(vendor.sys, "path", ["app", "site-packages", vendor.VENDOR_SITE]), \
                mock.patch.object(vendor, "is_release", lambda: True):
            vendor.add_vendor_site_to_path()
            self.assertEqual(vendor.sys.path, ["app", vendor.VENDOR_SITE, "site-packages"])

    def test_package_that_cannot_load_gives_e15(self) -> None:
        from core import vendor

        err = io.StringIO()
        # stderr first: mock resolves "sys.stderr" through importlib.import_module.
        with mock.patch("sys.stderr", err), \
                mock.patch.object(vendor, "ensure_vendor_site", lambda: None), \
                mock.patch.object(vendor.importlib.util, "find_spec", lambda name: object()), \
                mock.patch.object(vendor.importlib, "import_module",
                                  mock.Mock(side_effect=ImportError("No module named '_cffi_backend'"))):
            with self.assertRaises(SystemExit):
                vendor.ensure_package("paramiko", "paramiko")
        self.assertIn("E15", err.getvalue())
        self.assertIn("_cffi_backend", err.getvalue())


class PrivateFolderTests(unittest.TestCase):
    """ensure_private_dir tightens only when the folder is open, and fails when it stays open."""

    def test_private_folder_is_not_touched(self) -> None:
        from core import fileperm

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(fileperm, "check_private", lambda *a, **k: None), \
                mock.patch.object(fileperm, "restrict_to_owner") as restrict:
            self.assertFalse(fileperm.ensure_private_dir(os.path.join(tmp, "reports")))
            self.assertTrue(os.path.isdir(os.path.join(tmp, "reports")))
        restrict.assert_not_called()

    def test_open_folder_is_tightened_once(self) -> None:
        from core import fileperm

        state = {"open": True}

        def check(*a, **k):
            if state["open"]:
                raise fileperm.FilePermError("open")

        def restrict(path, directory=False):
            state["open"] = False

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(fileperm, "check_private", check), \
                mock.patch.object(fileperm, "restrict_to_owner", mock.Mock(side_effect=restrict)) as r:
            self.assertTrue(fileperm.ensure_private_dir(tmp))
        r.assert_called_once()

    def test_still_open_after_fix_raises(self) -> None:
        from core import fileperm

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(fileperm, "check_private",
                                  mock.Mock(side_effect=fileperm.FilePermError("open"))), \
                mock.patch.object(fileperm, "restrict_to_owner"):
            with self.assertRaises(fileperm.FilePermError):
                fileperm.ensure_private_dir(tmp)

    @unittest.skipUnless(os.name == "nt", "Windows ACL")
    def test_real_folder_is_private_on_windows(self) -> None:
        """A folder made by ensure_private_dir passes the reader check (only this user, SYSTEM, Administrators)."""
        from core import fileperm

        with tempfile.TemporaryDirectory() as tmp:
            folder = os.path.join(tmp, "reports")
            fileperm.ensure_private_dir(folder)
            fileperm.check_private(folder, directory=True, readers=True)

    def test_backup_folder_failure_stops_before_change(self) -> None:
        from core import reports
        from core.fileperm import FilePermError
        from core.utils import HaltError

        with mock.patch.object(reports, "ensure_private_dir", mock.Mock(side_effect=FilePermError("open"))), \
                mock.patch("sys.stderr", io.StringIO()) as err:
            with self.assertRaises(HaltError):
                reports.begin_replaced_run()
        self.assertIn("E23", err.getvalue())


class HostKeyStoreTests(unittest.TestCase):
    """The host-key store must not be writable by others before any key is read."""

    def test_open_store_is_tightened_with_warning(self) -> None:
        from ssh import hostkeys

        with tempfile.TemporaryDirectory() as tmp:
            store = os.path.join(tmp, "certs", "known_hosts")
            os.makedirs(os.path.dirname(store))
            open(store, "w").close()
            with mock.patch.object(hostkeys, "_store_path", lambda: store), \
                    mock.patch.object(hostkeys, "SSH_KNOWN_HOSTS", ""), \
                    mock.patch.object(hostkeys, "_inside_toolkit", lambda p: True), \
                    mock.patch("core.fileperm.ensure_private_dir", lambda *a, **k: False), \
                    mock.patch("core.fileperm.keep_private", lambda *a, **k: True), \
                    mock.patch.object(hostkeys, "_confirm_stored_keys", lambda p: None), \
                    mock.patch("sys.stderr", io.StringIO()) as err:
                hostkeys.require_private_host_key_store()
        self.assertIn("WARNING", err.getvalue())
        self.assertIn("added by someone else", err.getvalue())

    def test_store_that_stays_open_stops_with_e28(self) -> None:
        from core.fileperm import FilePermError
        from core.utils import HaltError
        from ssh import hostkeys

        with tempfile.TemporaryDirectory() as tmp:
            store = os.path.join(tmp, "certs", "known_hosts")
            with mock.patch.object(hostkeys, "_store_path", lambda: store), \
                    mock.patch.object(hostkeys, "SSH_KNOWN_HOSTS", ""), \
                    mock.patch.object(hostkeys, "_inside_toolkit", lambda p: True), \
                    mock.patch("core.fileperm.ensure_private_dir", mock.Mock(side_effect=FilePermError("open"))), \
                    mock.patch("sys.stderr", io.StringIO()) as err:
                with self.assertRaises(HaltError):
                    hostkeys.require_private_host_key_store()
        self.assertIn("E28", err.getvalue())

    def test_private_store_prints_nothing(self) -> None:
        from ssh import hostkeys

        with tempfile.TemporaryDirectory() as tmp:
            store = os.path.join(tmp, "certs", "known_hosts")
            with mock.patch.object(hostkeys, "_store_path", lambda: store), \
                    mock.patch.object(hostkeys, "SSH_KNOWN_HOSTS", ""), \
                    mock.patch.object(hostkeys, "_inside_toolkit", lambda p: True), \
                    mock.patch("core.fileperm.ensure_private_dir", lambda *a, **k: False), \
                    mock.patch("sys.stderr", io.StringIO()) as err:
                hostkeys.require_private_host_key_store()
        self.assertEqual(err.getvalue(), "")


class RangeSettingTests(unittest.TestCase):
    """The Python range settings are checked before use (E22)."""

    def test_good_range(self) -> None:
        self.assertEqual(pycheck.range_problem((3, 11, 5), (3, 15), (3, 14)), "")

    def test_bad_ranges(self) -> None:
        for args in (((3,), (3, 15), (3, 14)), ((3, 16), (3, 15), (3, 15)), ((3, 11), (3, 15), (3, 16)),
                     ((3, 11), (4, 0), (3, 14)), ("3.11", (3, 15), (3, 14)), ((3, True), (3, 15), (3, 14)),
                     ((3, 11, 5, 1), (3, 15), (3, 14))):
            self.assertTrue(pycheck.range_problem(*args), args)

    def test_start_up_stops_with_e22(self) -> None:
        import config

        with mock.patch.object(config, "PYTHON_SUPPORTED_MIN", (3,)), \
                mock.patch("sys.stderr", io.StringIO()) as err:
            with self.assertRaises(SystemExit):
                pycheck.check_python(release=False)
        self.assertIn("ERROR E22", err.getvalue())

    def test_menu_d_refuses_bad_range(self) -> None:
        from core import vendor

        with mock.patch.object(vendor, "PYTHON_SUPPORTED_MIN", (3,)):
            with self.assertRaises(ValueError):
                vendor._target_pythons()


class TrustFolderTests(unittest.TestCase):
    """certs/ is created private but an existing one is never tightened without a word."""

    def test_existing_folder_left_alone(self) -> None:
        from core import fileperm

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(fileperm, "keep_private") as keep:
            fileperm.create_private_dir(tmp, readers=False)
        keep.assert_not_called()

    def test_new_folder_made_private(self) -> None:
        from core import fileperm

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(fileperm, "keep_private") as keep:
            fileperm.create_private_dir(os.path.join(tmp, "certs"), readers=False)
        keep.assert_called_once()

    def test_machine_id_does_not_tighten_existing_certs(self) -> None:
        from core import utils

        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "certs"))
            with mock.patch.object(utils, "REPO_ROOT", tmp), \
                    mock.patch("core.fileperm.keep_private") as keep:
                utils.install_machine_id()
            keep.assert_not_called()

    def test_store_path_follows_ca_dirname(self) -> None:
        import config
        from ssh import hostkeys

        with mock.patch.object(hostkeys, "SSH_KNOWN_HOSTS", ""), \
                    mock.patch.object(hostkeys, "_inside_toolkit", lambda p: True), \
                mock.patch.object(config, "CA_DIRNAME", "trust"):
            self.assertEqual(os.path.basename(os.path.dirname(hostkeys._store_path())), "trust")

    def test_warning_names_ca_files_when_folder_tightened(self) -> None:
        from ssh import hostkeys

        with tempfile.TemporaryDirectory() as tmp:
            store = os.path.join(tmp, "certs", "known_hosts")
            with mock.patch.object(hostkeys, "_store_path", lambda: store), \
                    mock.patch.object(hostkeys, "_inside_toolkit", lambda p: True), \
                    mock.patch("core.fileperm.ensure_private_dir", lambda *a, **k: True), \
                    mock.patch.object(hostkeys, "_confirm_stored_keys", lambda p: None), \
                    mock.patch("sys.stderr", io.StringIO()) as err:
                hostkeys.require_private_host_key_store()
        self.assertIn("Controller CA files", err.getvalue())

    def test_store_outside_toolkit_is_only_checked(self) -> None:
        from core.fileperm import FilePermError
        from core.utils import HaltError
        from ssh import hostkeys

        with tempfile.TemporaryDirectory() as tmp:
            store = os.path.join(tmp, "known_hosts")
            open(store, "w").close()
            with mock.patch.object(hostkeys, "_store_path", lambda: store), \
                    mock.patch.object(hostkeys, "_inside_toolkit", lambda p: False), \
                    mock.patch("core.fileperm.check_private", mock.Mock(side_effect=FilePermError("open"))), \
                    mock.patch("core.fileperm.restrict_to_owner") as restrict, \
                    mock.patch("sys.stderr", io.StringIO()) as err:
                with self.assertRaises(HaltError):
                    hostkeys.require_private_host_key_store()
        restrict.assert_not_called()
        self.assertIn("E28", err.getvalue())


class ConnFileOnceTests(unittest.TestCase):
    """The SSH connection counts check reports/ once per session, not after every connection."""

    def test_failure_is_remembered(self) -> None:
        from core.fileperm import FilePermError
        from ssh import client

        calls = []

        def fail(path, **k):
            calls.append(path)
            raise FilePermError("open")

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(client, "_CONN_FILE", os.path.join(tmp, "r", ".ssh-recent.json")), \
                mock.patch.object(client, "_conn_dir_ok", None), \
                mock.patch("core.fileperm.ensure_private_dir", fail):
            client._save_conn_times()
            client._save_conn_times()
            self.assertFalse(os.path.exists(os.path.join(tmp, "r", ".ssh-recent.json")))
        self.assertEqual(len(calls), 1)


class WalkCryptoTests(unittest.TestCase):
    """A pysnmp walk whose cryptography cannot load says so once (E15) and does not retry."""

    def setUp(self) -> None:
        from core import snmp_validate

        self._saved = snmp_validate._CRYPTO_PROBLEM
        snmp_validate._CRYPTO_PROBLEM = None

    def tearDown(self) -> None:
        from core import snmp_validate

        snmp_validate._CRYPTO_PROBLEM = self._saved

    def test_problem_reported_once(self) -> None:
        import builtins
        from core import snmp_validate

        real_import = builtins.__import__

        def fake_import(name, *args, **kwargs):
            if name.startswith("cryptography.hazmat.primitives.ciphers"):
                raise ImportError("No module named '_cffi_backend'")
            return real_import(name, *args, **kwargs)

        with mock.patch("sys.stderr", io.StringIO()) as err, \
                mock.patch.object(builtins, "__import__", fake_import):
            first = snmp_validate.pysnmp_crypto_problem()
            second = snmp_validate.pysnmp_crypto_problem()
        self.assertIn("_cffi_backend", first)
        self.assertEqual(first, second)
        self.assertEqual(err.getvalue().count("E15"), 1)

    def test_walk_fails_at_once_without_retry(self) -> None:
        from core import snmp_validate

        validator = snmp_validate.SNMPValidator()
        snmp_validate._CRYPTO_PROBLEM = "No module named '_cffi_backend'"
        with mock.patch.object(validator, "_cached_detect", lambda: ("pysnmp", None)), \
                mock.patch.object(validator, "_validate_snmp_walk_pysnmp") as walk:
            ok = validator._validate_snmp_walk_one("192.0.2.1", "u", "a" * 16, "p" * 16)
        self.assertFalse(ok)
        walk.assert_not_called()
        self.assertIn("_cffi_backend", validator.last_error)


class MenuDQuietTests(unittest.TestCase):
    """Menu D runs pip quietly and prints one line per Python version."""

    def test_pip_quiet_and_summary(self) -> None:
        from core import vendor

        calls = []
        with tempfile.TemporaryDirectory() as tmp:
            wheels = os.path.join(tmp, "wheels")
            with mock.patch.object(vendor, "VENDOR_WHEELS", wheels), \
                    mock.patch.object(vendor, "VENDOR_SITE", os.path.join(tmp, "site")), \
                    mock.patch.object(vendor, "_target_pythons", lambda: ["3.14"]), \
                    mock.patch.object(vendor, "_pinned_wheels", lambda: {}), \
                    mock.patch.object(vendor, "ensure_vendor_site", lambda: None), \
                    mock.patch.object(vendor.subprocess, "run", lambda cmd, **k: calls.append(cmd)), \
                    mock.patch("sys.stderr", io.StringIO()) as err:
                vendor.download_vendor_wheels()
        self.assertIn("-q", calls[0])
        self.assertIn("--disable-pip-version-check", calls[0])
        self.assertIn("Python 3.14: 0 new wheel(s)", err.getvalue())


class CaHintTests(unittest.TestCase):
    """E06 hints follow the cause: permissions never suggest INSECURE_API."""

    def test_permission_problem(self) -> None:
        from core.run import _ca_hints

        hints = " ".join(_ca_hints(permission=True))
        self.assertNotIn("INSECURE_API", hints)
        self.assertIn("Restrict", hints)
        self.assertIn("BUILTIN", hints)

    def test_missing_file(self) -> None:
        from core.run import _ca_hints

        hints = " ".join(_ca_hints(permission=False))
        self.assertIn("root CA of the certificate", hints)


class StoredKeyConfirmTests(unittest.TestCase):
    """After the store is tightened, its keys are listed and must be confirmed before use."""

    def _store(self, tmp: str) -> str:
        """A known_hosts file with one real ed25519 key line."""
        from paramiko import Ed25519Key  # noqa: F401
        path = os.path.join(tmp, "known_hosts")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("box.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n")
        return path

    def test_yes_continues_and_lists_keys(self) -> None:
        from ssh import hostkeys

        with tempfile.TemporaryDirectory() as tmp:
            path = self._store(tmp)
            with mock.patch("builtins.input", lambda p: "y"), \
                    mock.patch("sys.stderr", io.StringIO()) as err:
                hostkeys._confirm_stored_keys(path)
        self.assertIn("box.example.com  ssh-ed25519  SHA256:", err.getvalue())

    def test_enter_stops_with_e28(self) -> None:
        from core.utils import HaltError
        from ssh import hostkeys

        with tempfile.TemporaryDirectory() as tmp:
            path = self._store(tmp)
            with mock.patch("builtins.input", lambda p: ""), \
                    mock.patch("sys.stderr", io.StringIO()) as err:
                with self.assertRaises(HaltError):
                    hostkeys._confirm_stored_keys(path)
        self.assertIn("E28", err.getvalue())


class ShadowedWheelKeptTests(unittest.TestCase):
    """Menu D keeps a shadowed abi3 wheel in vendor/wheels but does not unpack it."""

    def test_kept_not_unpacked(self) -> None:
        from core import vendor

        with tempfile.TemporaryDirectory() as tmp:
            wheels = os.path.join(tmp, "wheels")
            os.makedirs(wheels)
            names = ("cryptography-50.0.2-cp311-abi3-win_amd64.whl",
                     "cryptography-50.0.2-cp315-abi3.abi3t-win_amd64.whl")
            for name in names:
                with open(os.path.join(wheels, name), "wb") as fh:
                    fh.write(name.encode())
            pins = {("cryptography", "50.0.2"): {vendor._file_sha256(os.path.join(wheels, n)) for n in names}}
            extracted = []
            with mock.patch.object(vendor, "VENDOR_WHEELS", wheels), \
                    mock.patch.object(vendor, "VENDOR_SITE", os.path.join(tmp, "site")), \
                    mock.patch.object(vendor, "_target_pythons", lambda: ["3.15"]), \
                    mock.patch.object(vendor, "_pinned_wheels", lambda: pins), \
                    mock.patch.object(vendor, "ensure_vendor_site", lambda: None), \
                    mock.patch.object(vendor, "_extract_wheel", lambda path, dest: extracted.append(os.path.basename(path))), \
                    mock.patch.object(vendor.subprocess, "run", lambda cmd, **k: None), \
                    mock.patch("sys.stderr", io.StringIO()) as err:
                vendor.download_vendor_wheels()
            self.assertTrue(os.path.isfile(os.path.join(wheels, names[1])))
        self.assertEqual(extracted, [names[0]])
        self.assertIn("Not unpacked: " + names[1], err.getvalue())

    def test_permission_hint_has_no_joined_words(self) -> None:
        from core.run import _ca_hints

        text = " ".join(_ca_hints(permission=True))
        self.assertIn("the same for any other group", text)


class StopAfterConfirmTests(unittest.TestCase):
    """A stop after the confirm marks the boxes never reached as failed with its code, and still reports."""

    def test_unreached_boxes_failed_with_code(self) -> None:
        from core import run
        from core.inventory import STATUS_FAILED, STATUS_PREVIEW, Target
        from core.utils import HaltError

        boxes = [Target(appliance_id="a1", hostname="a"),
                 Target(appliance_id="b1", hostname="b")]

        def preview():
            for t in boxes:
                t.status = STATUS_PREVIEW

        def apply(go):
            raise HaltError("stored host keys not confirmed", code="E28")

        reports = []
        with mock.patch("builtins.input", lambda p: "y"), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(HaltError):
                run.preview_then_apply(boxes, preview=preview, apply=apply,
                                       report=lambda dry, at: reports.append(dry), prompt="Run {boxes} now?")
        self.assertEqual([t.status for t in boxes], [STATUS_FAILED, STATUS_FAILED])
        self.assertEqual([t.code for t in boxes], ["E28", "E28"])
        self.assertIn("Not run", boxes[0].error)
        self.assertEqual(reports, [True, False])

    def test_halt_carries_its_code(self) -> None:
        from core.utils import HaltError, halt

        with mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(HaltError) as stop:
                halt("E06", "no CA")
        self.assertEqual(stop.exception.code, "E06")


class FullCheckFixTests(unittest.TestCase):
    """Escape codes in the key list, operator stops after the confirm, and the E06 permission flag."""

    def test_key_list_strips_escape_codes(self) -> None:
        from ssh import hostkeys

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "known_hosts")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("evil\x1b[2K\x1b[1Agood.example.com ssh-ed25519 "
                         "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n")
            lines = hostkeys._stored_key_lines(path)
        self.assertEqual(len(lines), 1)
        self.assertNotIn("\x1b", lines[0])
        self.assertIn("good.example.com", lines[0])

    def test_eof_after_confirm_notes_unreached_boxes(self) -> None:
        from core import run
        from core.inventory import STATUS_PENDING, STATUS_PREVIEW, Target

        boxes = [Target(appliance_id="a1", hostname="a")]

        def preview():
            boxes[0].status = STATUS_PREVIEW

        def apply(go):
            raise EOFError

        reports = []
        with mock.patch("builtins.input", lambda p: "y"), \
                mock.patch("sys.stderr", io.StringIO()), mock.patch("sys.stdout", io.StringIO()):
            with self.assertRaises(EOFError):
                run.preview_then_apply(boxes, preview=preview, apply=apply,
                                       report=lambda dry, at: reports.append(dry), prompt="Run {boxes} now?")
        self.assertEqual(boxes[0].status, STATUS_PENDING)
        self.assertEqual(boxes[0].code, "E26")
        self.assertIn("stopped by the operator", boxes[0].error)
        self.assertEqual(reports, [True, False])

    def test_permission_flag_set_where_wrapped(self) -> None:
        from core import ca_pin
        from core.fileperm import FilePermError

        with mock.patch.object(ca_pin, "reject_loose", mock.Mock(side_effect=FilePermError("reworded text"))):
            with self.assertRaises(ca_pin.CaPinError) as stop:
                ca_pin._reject_loose("x")
        self.assertTrue(stop.exception.permission)
        self.assertFalse(ca_pin.CaPinError("missing").permission)


class StopReportCodeTests(unittest.TestCase):
    """A not-reached box keeps its stop code in the report; an interrupted prompt ends its line."""

    def test_report_writes_code_for_not_reached_box(self) -> None:
        from core.inventory import STATUS_OK, STATUS_PENDING, Target
        from core.run import report_target_fields

        box = Target(appliance_id="a1", hostname="a")
        box.status, box.code = STATUS_PENDING, "E26"
        self.assertEqual(report_target_fields(box)["code"], "E26")
        box.status = STATUS_OK
        self.assertEqual(report_target_fields(box)["code"], "")

    def test_interrupted_prompt_prints_newline(self) -> None:
        from core import ui

        def interrupted(prompt):
            raise KeyboardInterrupt

        with mock.patch.object(ui, "_builtin_input", interrupted), \
                mock.patch.object(ui, "flush_typeahead", lambda: None), \
                mock.patch("sys.stdout", io.StringIO()) as out:
            with self.assertRaises(KeyboardInterrupt):
                ui.input("Continue? [y/N]: ")
        self.assertEqual(out.getvalue(), "\n")


if __name__ == "__main__":
    unittest.main()
