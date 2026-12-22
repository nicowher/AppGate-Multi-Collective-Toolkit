"""Toolkit updater (menu U in a release): signature and checksum checks, safe unpack, config merge, swap and rollback.

Every key is made in the test and every file is in a temporary folder; no
network, no real install is touched.
"""
import base64
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "app"))

from core import update_swap, update_verify  # noqa: E402
from core.update_verify import UpdateVerifyError  # noqa: E402


def _keypair():
    """A throwaway Ed25519 key, its 8-byte id, and the public key as update_verify reads it."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    key_id = os.urandom(8)
    pub = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    pub_text = "untrusted comment: test key\n" + base64.b64encode(b"Ed" + key_id + pub).decode() + "\n"
    return key, key_id, pub_text


def _minisig(key, key_id, data: bytes, trusted: str = "test release", alg: bytes = b"ED") -> str:
    """A minisign signature made the way release/sign_release.py makes it."""
    sig = key.sign(hashlib.blake2b(data, digest_size=64).digest() if alg == b"ED" else data)
    glob = key.sign(sig + trusted.encode())
    return ("untrusted comment: x\n" + base64.b64encode(alg + key_id + sig).decode() + "\n"
            + f"trusted comment: {trusted}\n" + base64.b64encode(glob).decode() + "\n")


class VerifyTests(unittest.TestCase):
    """Only a zip listed in a SHA256SUMS signed by the shipped key passes."""

    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.key, self.key_id, pub_text = _keypair()
        self.pub = update_verify.parse_public_key(pub_text)
        self.zip = os.path.join(self.tmp, "AppGate-Multi-Collective-Toolkit-9.0.0-windows.zip")
        with open(self.zip, "wb") as fh:
            fh.write(b"zip bytes")
        self.sums = f"{update_verify.file_sha256(self.zip)}  {os.path.basename(self.zip)}\n".encode()

    def test_good_release_passes(self) -> None:
        sig = _minisig(self.key, self.key_id, self.sums, "AppGate Multi-Collective Toolkit 9.0.0")
        self.assertIn("9.0.0", update_verify.verify_release_zip(self.zip, self.sums, sig, public_key=self.pub))

    def test_changed_zip_fails(self) -> None:
        sig = _minisig(self.key, self.key_id, self.sums)
        with open(self.zip, "ab") as fh:
            fh.write(b"!")
        with self.assertRaisesRegex(UpdateVerifyError, "does not match its signed checksum"):
            update_verify.verify_release_zip(self.zip, self.sums, sig, public_key=self.pub)

    def test_changed_sums_fails(self) -> None:
        sig = _minisig(self.key, self.key_id, self.sums)
        forged = self.sums.replace(self.sums[:4], b"0000")
        with self.assertRaisesRegex(UpdateVerifyError, "does not match"):
            update_verify.verify_release_zip(self.zip, forged, sig, public_key=self.pub)

    def test_other_key_fails(self) -> None:
        other, other_id, _ = _keypair()
        with self.assertRaisesRegex(UpdateVerifyError, "different key"):
            update_verify.verify_release_zip(self.zip, self.sums, _minisig(other, other_id, self.sums),
                                             public_key=self.pub)
        # Same key id, different key: the signature itself fails.
        with self.assertRaisesRegex(UpdateVerifyError, "does not match"):
            update_verify.verify_release_zip(self.zip, self.sums, _minisig(other, self.key_id, self.sums),
                                             public_key=self.pub)

    def test_trusted_comment_cannot_be_swapped(self) -> None:
        sig = _minisig(self.key, self.key_id, self.sums, "AppGate Multi-Collective Toolkit 9.0.0")
        forged = sig.replace("9.0.0", "9.9.9")
        with self.assertRaises(UpdateVerifyError):
            update_verify.verify_release_zip(self.zip, self.sums, forged, public_key=self.pub)

    def test_legacy_and_garbage_refused(self) -> None:
        with self.assertRaisesRegex(UpdateVerifyError, "legacy"):
            update_verify.verify_minisig(self.sums, _minisig(self.key, self.key_id, self.sums, alg=b"Ed"), self.pub)
        for bad in ("", "x\ny\nz\nw\n", "untrusted comment: a\n!!!\ntrusted comment: b\nAAAA\n"):
            with self.assertRaises(UpdateVerifyError):
                update_verify.verify_minisig(self.sums, bad, self.pub)

    def test_unlisted_zip_refused(self) -> None:
        sig = _minisig(self.key, self.key_id, self.sums)
        with self.assertRaisesRegex(UpdateVerifyError, "does not list"):
            update_verify.verify_release_zip(self.zip, self.sums, sig, zip_name="other.zip", public_key=self.pub)

    def test_missing_public_key_refuses(self) -> None:
        with self.assertRaisesRegex(UpdateVerifyError, "no release signing key"):
            update_verify.load_release_public_key(os.path.join(self.tmp, "none.pub"))

    def test_sums_parser(self) -> None:
        good = ("a" * 64 + "  one.zip\n" + "B" * 64 + " *two.zip\n").encode()
        self.assertEqual(update_verify.parse_sums(good), {"one.zip": "a" * 64, "two.zip": "b" * 64})
        for bad in (b"", b"zz  one.zip\n", ("a" * 64 + "  ../x.zip\n").encode(),
                    ("a" * 64 + "  x.zip\n" + "b" * 64 + "  x.zip\n").encode(), b"\xff\xfe", b"a" * 70000):
            with self.assertRaises(UpdateVerifyError):
                update_verify.parse_sums(bad)


def _make_release_zip(path: str, version: str, top: str = "AppGate-Multi-Collective-Toolkit/", extra=None,
                      py_min=(3, 11, 5), py_max=(3, 15)) -> None:
    """A small zip shaped like a release: launchers, app/main.py, config.py, vendor/RELEASE and vendor/site."""
    files = {
        "MultiCollectiveToolkit-Windows.bat": "@echo off\r\n",
        "MultiCollectiveToolkit-Linux.sh": "#!/bin/sh\n",
        "README.md": f"readme {version}\n",
        "app/main.py": "print('main')\n",
        "app/config.py": (f"DEBUG = False\nSSH_TIMEOUT = 30\nNEW_SETTING = 5\nPYTHON_SUPPORTED_MIN = {py_min!r}\n"
                          f"PYTHON_SUPPORTED_MAX = {py_max!r}\n"),
        "app/vendor/RELEASE": version + "\n",
        "app/vendor/site/pkg.py": "x = 1\n",
        "certs/": "",
    }
    files.update(extra or {})
    with zipfile.ZipFile(path, "w") as z:
        for name, text in files.items():
            if name.endswith("/"):
                z.writestr(top + name, b"")
            else:
                z.writestr(top + name, text)


class UnpackTests(unittest.TestCase):
    """Unsafe zips are refused before anything is written; a good one loses its top folder."""

    def setUp(self) -> None:
        from tools import updater

        self.updater = updater
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def _zip(self, names) -> str:
        path = os.path.join(self.tmp, f"z{len(os.listdir(self.tmp))}.zip")
        with zipfile.ZipFile(path, "w") as z:
            for name in names:
                z.writestr(name, "x")
        return path

    def test_good_zip_strips_top_folder(self) -> None:
        path = os.path.join(self.tmp, "r.zip")
        _make_release_zip(path, "9.0.0")
        dest = os.path.join(self.tmp, "out")
        self.updater.safe_unpack(path, dest)
        self.assertTrue(os.path.isfile(os.path.join(dest, "app", "main.py")))
        self.assertTrue(os.path.isdir(os.path.join(dest, "certs")))

    def test_unsafe_zips_refused(self) -> None:
        # A backslash name is refused too, but zipfile on Windows turns it into "/" when writing, so it is not built here.
        cases = [["top/../evil.txt"], ["/abs.txt"], ["top/a:b.txt"], ["one/a", "two/b"]]
        for names in cases:
            dest = os.path.join(self.tmp, "o" + str(len(os.listdir(self.tmp))))
            with self.assertRaises(self.updater.UpdateError, msg=names):
                self.updater.safe_unpack(self._zip(names), dest)
            self.assertFalse(os.path.exists(dest), names)

    def test_symlink_refused(self) -> None:
        path = os.path.join(self.tmp, "link.zip")
        with zipfile.ZipFile(path, "w") as z:
            info = zipfile.ZipInfo("top/link")
            info.external_attr = (0o120777 << 16)
            z.writestr(info, "target")
        with self.assertRaisesRegex(self.updater.UpdateError, "symbolic link"):
            self.updater.safe_unpack(path, os.path.join(self.tmp, "o"))

    def test_entry_and_size_limits(self) -> None:
        path = self._zip(["top/a", "top/b", "top/c"])
        with mock.patch.object(self.updater, "UPDATE_MAX_ZIP_ENTRIES", 2):
            with self.assertRaisesRegex(self.updater.UpdateError, "entries"):
                self.updater.safe_unpack(path, os.path.join(self.tmp, "o1"))
        with mock.patch.object(self.updater, "UPDATE_MAX_UNPACKED_MB", 0):
            with self.assertRaisesRegex(self.updater.UpdateError, "unpacks to more"):
                self.updater.safe_unpack(path, os.path.join(self.tmp, "o2"))

    def test_not_a_zip(self) -> None:
        path = os.path.join(self.tmp, "x.zip")
        with open(path, "wb") as fh:
            fh.write(b"not a zip")
        with self.assertRaisesRegex(self.updater.UpdateError, "not a readable zip"):
            self.updater.safe_unpack(path, os.path.join(self.tmp, "o"))

    def test_check_staged(self) -> None:
        path = os.path.join(self.tmp, "r.zip")
        _make_release_zip(path, "9.0.0")
        dest = os.path.join(self.tmp, "ok")
        self.updater.safe_unpack(path, dest)
        self.assertEqual(self.updater.check_staged(dest), "9.0.0")
        old = os.path.join(self.tmp, "old.zip")
        _make_release_zip(old, "9.0.0", py_min=(4, 0), py_max=(4, 1))
        dest2 = os.path.join(self.tmp, "py")
        self.updater.safe_unpack(old, dest2)
        with self.assertRaisesRegex(self.updater.UpdateError, "needs Python 4.0 to 4.1"):
            self.updater.check_staged(dest2)
        os.remove(os.path.join(dest, "app", "main.py"))
        with self.assertRaisesRegex(self.updater.UpdateError, "app/main.py is missing"):
            self.updater.check_staged(dest)

    def test_broken_config_refused(self) -> None:
        path = os.path.join(self.tmp, "r.zip")
        _make_release_zip(path, "9.0.0")
        for text, why in (("", "no supported Python range"), ("DEBUG = (\n", "cannot be read"),
                          ("PYTHON_SUPPORTED_MIN = (3, 11, 5)\n", "no supported Python range")):
            dest = os.path.join(self.tmp, "c" + str(len(os.listdir(self.tmp))))
            self.updater.safe_unpack(path, dest)
            with open(os.path.join(dest, "app", "config.py"), "w", encoding="utf-8") as fh:
                fh.write(text)
            with self.assertRaisesRegex(self.updater.UpdateError, why):
                self.updater.check_staged(dest)

    def test_versions(self) -> None:
        pv = self.updater.parse_version
        self.assertEqual(pv("v2.3.0"), (2, 3, 0))
        self.assertLess(pv("2.2.0"), pv("2.10.0"))
        for bad in ("", "latest", "2.x", "1.2.3.4.5", "２.0", "9" * 10):
            self.assertIsNone(pv(bad), bad)


class MergeTests(unittest.TestCase):
    """The operator's values carry into the new config.py by name; derived lines and new defaults do not change."""

    def test_merge(self) -> None:
        base = ("DEBUG = False\nSSH_TIMEOUT = 30\nGONE = 1\nLAB_MODE = False\nSSH_STRICT_HOST_KEY = not LAB_MODE\n"
                "MODES = ('a',)\nPY_MAX = (3, 15)\n")
        old = ("DEBUG = True\nSSH_TIMEOUT = 45\nGONE = 1\nLAB_MODE = True\nSSH_STRICT_HOST_KEY = not LAB_MODE\n"
               "MODES = (\n    'a',\n    'b',\n)\nPY_MAX = (3, 15)\n")
        new = ("DEBUG = False  # off\nSSH_TIMEOUT = 30\nNEW = 7\nLAB_MODE = False\nSSH_STRICT_HOST_KEY = not LAB_MODE\n"
               "MODES = ('a',)\nPY_MAX = (3, 16)\n")
        text, carried, removed = update_swap.merge_config(old, new, base)
        ns: dict = {}
        exec(compile(text, "config", "exec"), ns)  # noqa: S102 - test-only check that the merged file still runs
        self.assertEqual((ns["DEBUG"], ns["SSH_TIMEOUT"], ns["NEW"], ns["LAB_MODE"]), (True, 45, 7, True))
        self.assertFalse(ns["SSH_STRICT_HOST_KEY"])
        self.assertEqual(ns["MODES"], ("a", "b"))
        self.assertEqual(carried, ["DEBUG", "LAB_MODE", "MODES", "SSH_TIMEOUT"])
        self.assertEqual(removed, ["GONE"])
        # Not changed by the operator: the new release's own default is kept.
        self.assertEqual(ns["PY_MAX"], (3, 16))

    def test_without_base_only_named_settings(self) -> None:
        old = "DEBUG = True\nPY_MAX = (3, 15)\n"
        new = "DEBUG = False\nPY_MAX = (3, 16)\n"
        text, carried, _ = update_swap.merge_config(old, new, None, frozenset({"DEBUG"}))
        self.assertEqual(carried, ["DEBUG"])
        self.assertIn("PY_MAX = (3, 16)", text)
        self.assertEqual(update_swap.merge_config(old, new)[1], [])

    def test_menu_s_names_read_from_settings(self) -> None:
        names = update_swap.menu_s_names(os.path.join(ROOT, "app"))
        self.assertIn("DEBUG", names)
        self.assertIn("LAB_MODE", names)
        self.assertNotIn("PYTHON_SUPPORTED_MAX", names)

    def test_utf8_and_line_breaks(self) -> None:
        old = "LABEL = 'café ünï'\r\nX = 1\n"
        new = "LABEL = 'plain'\r\nX = 2\n"
        text, carried, _ = update_swap.merge_config(old, new, None, frozenset({"LABEL", "X"}))
        self.assertEqual(carried, ["LABEL", "X"])
        self.assertIn("LABEL = 'café ünï'", text)
        self.assertIn("X = 1", text)

    def test_large_file_is_fast(self) -> None:
        import time

        start = time.monotonic()
        update_swap.merge_config("A = 1\n" * 20000, "A = 2\n", None, frozenset({"A"}))
        self.assertLess(time.monotonic() - start, 5)

    def test_bad_file_not_merged(self) -> None:
        self.assertEqual(update_swap.merge_config("DEBUG = (", "DEBUG = False\n"), ("DEBUG = False\n", [], []))


class SwapTests(unittest.TestCase):
    """The start-up swap: data kept, config merged, previous kept, rollback, and undo on a failed move."""

    def setUp(self) -> None:
        from tools import updater

        self.updater = updater
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.root = os.path.join(self.tmp, "install")
        app = os.path.join(self.root, "app")
        os.makedirs(os.path.join(app, "vendor", "site"))
        with open(os.path.join(app, "config.py"), "w") as fh:
            fh.write("DEBUG = True\nSSH_TIMEOUT = 45\nOLD_ONLY = 1\nPYTHON_SUPPORTED_MIN = (3, 11, 5)\n")
        # The installed release's untouched config.py: DEBUG and SSH_TIMEOUT were changed since.
        with open(os.path.join(app, ".release-config.py"), "w") as fh:
            fh.write("DEBUG = False\nSSH_TIMEOUT = 30\nOLD_ONLY = 1\nPYTHON_SUPPORTED_MIN = (3, 11, 5)\n")
        with open(os.path.join(app, "vendor", "RELEASE"), "w") as fh:
            fh.write("8.0.0\n")
        with open(os.path.join(app, "main.py"), "w") as fh:
            fh.write("old\n")
        for name, text in (("credentials.json", "{}"), ("README.md", "old readme"),
                           ("MultiCollectiveToolkit-Windows.bat", "@echo off\r\n"),
                           ("MultiCollectiveToolkit-Linux.sh", "#!/bin/sh\n")):
            with open(os.path.join(self.root, name), "w", newline="") as fh:
                fh.write(text)
        os.makedirs(os.path.join(self.root, "certs"))
        with open(os.path.join(self.root, "certs", "ca.pem"), "w") as fh:
            fh.write("ca")
        upd = os.path.join(self.root, ".update")
        paths = {"APP_DIR": app, "REPO_ROOT": self.root, "UPDATE_DIR": upd,
                 "STAGED_DIR": os.path.join(upd, "staged"), "PREVIOUS_DIR": os.path.join(upd, "previous"),
                 "PENDING_FILE": os.path.join(upd, "pending.json")}
        for name, value in paths.items():
            p = mock.patch.object(update_swap, name, value)
            p.start()
            self.addCleanup(p.stop)
            if hasattr(updater, name):
                p2 = mock.patch.object(updater, name, value)
                p2.start()
                self.addCleanup(p2.stop)
        os.makedirs(upd)
        self.paths = paths

    def _stage(self, version: str, extra=None) -> None:
        z = os.path.join(self.tmp, f"{version}.zip")
        _make_release_zip(z, version, extra=extra)
        self.updater.safe_unpack(z, self.paths["STAGED_DIR"])
        update_swap.write_pending("update", version, "staged")

    def _run(self) -> int:
        with mock.patch.dict(os.environ, {"AGTK_LAUNCHER": "1"}), mock.patch.object(sys, "argv", ["main.py"]), \
                mock.patch.object(update_swap, "_fapolicyd_present", lambda: False), \
                mock.patch("sys.stdout", io.StringIO()) as out:
            code = update_swap.run_pending()
        self.out = out.getvalue()
        return code

    def _read(self, *parts) -> str:
        with open(os.path.join(self.root, *parts), encoding="utf-8") as fh:
            return fh.read()

    def test_nothing_pending(self) -> None:
        self.assertIsNone(update_swap.run_pending())

    def test_update_then_rollback(self) -> None:
        self._stage("9.0.0", extra={"NEWFILE.txt": "new"})
        code = self._run()
        self.assertIn(code, (0, update_swap.RESTART_EXIT_CODE))
        self.assertEqual(update_swap.read_version(self.root), "9.0.0")
        self.assertEqual(self._read("README.md"), "readme 9.0.0\n")
        # Data kept in place.
        self.assertEqual(self._read("credentials.json"), "{}")
        self.assertEqual(self._read("certs", "ca.pem"), "ca")
        # Settings carried, new default kept, removed one listed.
        cfg = self._read("app", "config.py")
        self.assertIn("DEBUG = True", cfg)
        self.assertIn("SSH_TIMEOUT = 45", cfg)
        self.assertIn("NEW_SETTING = 5", cfg)
        self.assertIn("OLD_ONLY", self.out)
        self.assertEqual(update_swap.read_version(self.paths["PREVIOUS_DIR"]), "8.0.0")
        self.assertFalse(os.path.exists(self.paths["PENDING_FILE"]))
        # Each tree keeps its own untouched release config.
        self.assertIn("NEW_SETTING = 5", self._read("app", ".release-config.py"))
        self.assertNotIn("DEBUG = True", self._read("app", ".release-config.py"))
        with open(os.path.join(self.paths["PREVIOUS_DIR"], "app", ".release-config.py")) as fh:
            self.assertIn("SSH_TIMEOUT = 30", fh.read())
        self.assertFalse(os.path.exists(self.paths["STAGED_DIR"]))
        # Roll back: the old version returns and the file the update added goes with the swapped-out tree.
        with mock.patch.object(self.updater, "prompt_yes", lambda *a, **k: True), mock.patch("sys.stdout", io.StringIO()):
            self.assertTrue(self.updater.roll_back("9.0.0"))
        self._run()
        self.assertEqual(update_swap.read_version(self.root), "8.0.0")
        self.assertEqual(self._read("app", "main.py"), "old\n")
        self.assertFalse(os.path.exists(os.path.join(self.root, "NEWFILE.txt")))
        self.assertEqual(self._read("credentials.json"), "{}")
        self.assertEqual(update_swap.read_version(self.paths["PREVIOUS_DIR"]), "9.0.0")

    def test_failed_move_keeps_old_version(self) -> None:
        self._stage("9.0.0")
        real = os.replace
        calls = {"n": 0}

        def flaky(src, dst):
            calls["n"] += 1
            if calls["n"] == 5:
                raise PermissionError("in use")
            return real(src, dst)

        with mock.patch.object(update_swap.os, "replace", flaky), mock.patch("sys.stderr", io.StringIO()):
            self.assertIsNone(self._run())
        self.assertEqual(update_swap.read_version(self.root), "8.0.0")
        self.assertEqual(self._read("README.md"), "old readme")
        self.assertEqual(self._read("app", "main.py"), "old\n")
        self.assertFalse(os.path.exists(self.paths["PENDING_FILE"]))

    def test_rollback_copy_failure_only_warns(self) -> None:
        self._stage("9.0.0")
        os.makedirs(os.path.join(self.paths["PREVIOUS_DIR"], "app", "vendor"))
        real = os.replace

        def refuse_previous(src, dst):
            if os.path.basename(dst) in ("previous", "previous.old"):
                raise PermissionError("held open")
            return real(src, dst)

        err = io.StringIO()
        with mock.patch.object(update_swap.os, "replace", refuse_previous), mock.patch("sys.stderr", err):
            code = self._run()
        self.assertIsNotNone(code)
        self.assertEqual(update_swap.read_version(self.root), "9.0.0")
        self.assertFalse(os.path.exists(self.paths["PENDING_FILE"]))
        self.assertFalse(os.path.exists(self.paths["STAGED_DIR"]))
        self.assertIn("Could not keep the replaced version", err.getvalue())
        self.assertNotIn("kept for a rollback", self.out)

    def test_rollback_survives_a_later_stage(self) -> None:
        """Stage a rollback, then an update: the earlier version is still there (it was never moved)."""
        self._stage("9.0.0")
        self._run()
        with mock.patch.object(self.updater, "prompt_yes", lambda *a, **k: True), mock.patch("sys.stdout", io.StringIO()):
            self.assertTrue(self.updater.roll_back("9.0.0"))
        self.assertEqual(update_swap.read_pending(), ("rollback", "previous"))
        self.assertEqual(update_swap.read_version(self.paths["PREVIOUS_DIR"]), "8.0.0")
        # A later update stage replaces the marker but leaves previous/ alone.
        self._stage("9.1.0")
        self.assertEqual(update_swap.read_pending(), ("update", "staged"))
        self.assertEqual(update_swap.read_version(self.paths["PREVIOUS_DIR"]), "8.0.0")

    def test_failed_marker_write_installs_nothing(self) -> None:
        """A stage whose marker cannot be written leaves no marker, even over an older one."""
        key, key_id, pub_text = _keypair()
        pub = update_verify.parse_public_key(pub_text)
        z = os.path.join(self.tmp, "AppGate-Multi-Collective-Toolkit-9.0.0-windows.zip")
        _make_release_zip(z, "9.0.0")
        sums = f"{update_verify.file_sha256(z)}  {os.path.basename(z)}\n".encode()
        update_swap.write_pending("rollback", "8.0.0", "previous")  # an older marker
        with mock.patch.object(update_verify, "load_release_public_key", lambda *a: pub), \
                mock.patch.object(self.updater, "write_pending", mock.Mock(side_effect=OSError("disk full"))):
            with self.assertRaises(OSError):
                self.updater.stage(z, sums, _minisig(key, key_id, sums), os.path.basename(z))
        self.assertFalse(os.path.exists(self.paths["PENDING_FILE"]))
        self.assertIsNone(update_swap.run_pending())
        self.assertEqual(update_swap.read_version(self.root), "8.0.0")

    def test_old_marker_without_tree_still_works(self) -> None:
        self._stage("9.0.0")
        with open(self.paths["PENDING_FILE"], "w") as fh:
            json.dump({"action": "update", "version": "9.0.0"}, fh)
        self._run()
        self.assertEqual(update_swap.read_version(self.root), "9.0.0")

    def test_marker_cannot_name_another_folder(self) -> None:
        self._stage("9.0.0")
        with open(self.paths["PENDING_FILE"], "w") as fh:
            json.dump({"action": "update", "tree": "../../elsewhere"}, fh)
        with mock.patch("sys.stderr", io.StringIO()):
            self.assertIsNone(update_swap.run_pending())
        self.assertEqual(update_swap.read_version(self.root), "8.0.0")
        with self.assertRaises(ValueError):
            update_swap.write_pending("update", "9", "elsewhere")

    def test_update_dir_is_private(self) -> None:
        seen = []
        with mock.patch.object(self.updater, "ensure_private_dir", lambda path, **k: seen.append((path, k))):
            self.updater._private_update_dir()
        self.assertEqual(seen, [(self.paths["UPDATE_DIR"], {"readers": False})])

    def test_unreadable_pending_is_dropped(self) -> None:
        with open(self.paths["PENDING_FILE"], "w") as fh:
            fh.write("{not json")
        with mock.patch("sys.stderr", io.StringIO()):
            self.assertIsNone(update_swap.run_pending())
        self.assertFalse(os.path.exists(self.paths["PENDING_FILE"]))

    def test_fapolicyd_prints_commands_and_stops(self) -> None:
        self._stage("9.0.0")
        out = io.StringIO()
        with mock.patch.object(update_swap, "_fapolicyd_present", lambda: True), mock.patch("sys.stdout", out):
            self.assertEqual(update_swap.run_pending(), 0)
        self.assertIn(f"sudo fapolicyd-cli --file add {self.root}/", out.getvalue())

    def test_changed_windows_launcher_left_as_new(self) -> None:
        self._stage("9.0.0", extra={"MultiCollectiveToolkit-Windows.bat": "@echo off\r\nrem new\r\n"})
        with mock.patch.object(update_swap.os, "name", "nt"):
            code = self._run()
        self.assertEqual(code, 0)
        self.assertEqual(self._read("MultiCollectiveToolkit-Windows.bat"), "@echo off\n")
        self.assertTrue(os.path.isfile(os.path.join(self.root, "MultiCollectiveToolkit-Windows.bat.new")))

    def test_stage_refuses_same_version_and_bad_signature(self) -> None:
        key, key_id, pub_text = _keypair()
        pub = update_verify.parse_public_key(pub_text)
        z = os.path.join(self.tmp, "AppGate-Multi-Collective-Toolkit-9.0.0-windows.zip")
        _make_release_zip(z, "9.0.0")
        sums = f"{update_verify.file_sha256(z)}  {os.path.basename(z)}\n".encode()
        sig = _minisig(key, key_id, sums)
        with mock.patch.object(update_verify, "load_release_public_key", lambda *a: pub):
            with self.assertRaisesRegex(self.updater.UpdateError, "not newer"):
                self.updater.stage(z, sums, sig, os.path.basename(z), self.updater._require_newer("9.0.0"))
            self.assertFalse(os.path.exists(self.paths["PENDING_FILE"]))
            with self.assertRaises(UpdateVerifyError):
                self.updater.stage(z, sums, sig.replace("test release", "x"), os.path.basename(z))
            self.assertEqual(self.updater.stage(z, sums, sig, os.path.basename(z),
                                                self.updater._require_newer("8.0.0")), "9.0.0")
        self.assertTrue(os.path.isfile(self.paths["PENDING_FILE"]))


class HardeningTests(unittest.TestCase):
    """HTTPS-only redirects, a damaged zip, the private copy of a hand-copied zip, one version reader."""

    def setUp(self) -> None:
        from tools import updater

        self.updater = updater
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_redirect_to_http_refused(self) -> None:
        handler = self.updater._HttpsOnlyRedirect()
        req = mock.Mock()
        with self.assertRaisesRegex(self.updater.UpdateError, "non-HTTPS"):
            handler.redirect_request(req, None, 302, "Found", {}, "http://example.com/x.zip")

    def test_damaged_zip_is_update_error(self) -> None:
        path = os.path.join(self.tmp, "r.zip")
        _make_release_zip(path, "9.0.0")
        with open(path, "rb") as fh:
            data = bytearray(fh.read())
        # Flip bytes inside the first stored file's data: the CRC check fails while reading.
        start = data.index(b"@echo off")
        data[start:start + 4] = b"XXXX"
        with open(path, "wb") as fh:
            fh.write(bytes(data))
        with self.assertRaisesRegex(self.updater.UpdateError, "damaged"):
            self.updater.safe_unpack(path, os.path.join(self.tmp, "out"))

    def test_zip_file_is_checked_as_a_private_copy(self) -> None:
        folder = os.path.join(self.tmp, "in")
        os.makedirs(folder)
        name = "AppGate-Multi-Collective-Toolkit-9.0.0-windows.zip"
        for f, data in ((name, b"zip"), ("SHA256SUMS", b"sums"), ("SHA256SUMS.minisig", b"sig")):
            with open(os.path.join(folder, f), "wb") as fh:
                fh.write(data)
        seen = {}

        def fake_stage(path, sums, sig, zip_name, check=None):
            seen.update(path=path, zip_name=zip_name)
            return "9.0.0"

        upd = os.path.join(self.tmp, ".update")
        with mock.patch.object(self.updater, "UPDATE_DIR", upd), mock.patch.object(self.updater, "stage", fake_stage), \
                mock.patch("builtins.input", lambda *_: os.path.join(folder, name)), mock.patch("sys.stdout", io.StringIO()):
            self.assertTrue(self.updater.from_zip_file("8.0.0"))
        self.assertTrue(seen["path"].startswith(upd))
        self.assertEqual(seen["zip_name"], name)
        self.assertFalse(os.path.exists(os.path.join(upd, "download")))

    def test_menu_title_uses_the_updater_reader(self) -> None:
        import main

        with mock.patch.object(main, "_read_release_version", lambda root: "9.9.9"):
            self.assertEqual(main._version(), "9.9.9")
        with mock.patch.object(main, "_read_release_version", lambda root: ""):
            self.assertEqual(main._version(), "(source)")


class SourceMenuUTests(unittest.TestCase):
    """Menu U in a source tree adds every version's builds from vendor/wheels after pip, or warns."""

    def test_reinstall_adds_wheels_or_warns(self) -> None:
        from core import vendor

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        staging = os.path.join(tmp, "site.new")
        seen = []
        for added, warned in ((3, False), (0, True)):
            err = io.StringIO()
            with mock.patch.object(vendor, "VENDOR_STAGING", staging), \
                    mock.patch.object(vendor, "_pip_pinned", lambda *a, **k: None), \
                    mock.patch.object(vendor, "_unpack_pinned_wheels", lambda dest, n=added: seen.append(dest) or n), \
                    mock.patch("sys.stderr", err):
                vendor.upgrade_vendor_packages()
            self.assertEqual(seen[-1], staging)
            self.assertEqual("holds builds for Python" in err.getvalue(), warned)
            self.assertTrue(os.path.isfile(os.path.join(staging, vendor._STAGING_DONE)))

    def test_unpack_refuses_unpinned_wheel(self) -> None:
        from core import vendor

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        wheels = os.path.join(tmp, "wheels")
        os.makedirs(wheels)
        with open(os.path.join(wheels, "fake-1.0-py3-none-any.whl"), "wb") as fh:
            fh.write(b"not pinned")
        with mock.patch.object(vendor, "VENDOR_WHEELS", wheels):
            with self.assertRaisesRegex(ValueError, "not in the pin"):
                vendor._unpack_pinned_wheels(os.path.join(tmp, "dest"))
        with mock.patch.object(vendor, "VENDOR_WHEELS", os.path.join(tmp, "none")):
            self.assertEqual(vendor._unpack_pinned_wheels(os.path.join(tmp, "dest")), 0)


class ZoneFromControllerTests(unittest.TestCase):
    """A Controller zone that is not an interface name is dropped; a typed blank zone is refused."""

    def test_controller_zone_dropped(self) -> None:
        from core.checks import controller_scoped_ip
        from core.inventory import appliance_hosts

        self.assertEqual(controller_scoped_ip("fe80::1%eth0"), "fe80::1%eth0")
        self.assertEqual(controller_scoped_ip("fe80::1%eth0\x1b[2J"), "fe80::1")
        box = {"hostname": "box.example.com",
               "networking": {"nics": [{"name": "eth0", "ipv6": {"static": [{"address": "fe80::1%\u202eevil"}]}}]}}
        _fqdn, ips = appliance_hosts(box)
        self.assertEqual(ips, ["fe80::1"])

    def test_blank_typed_zone_refused(self) -> None:
        from core.checks import normalize_allow_source

        for bad in ("fe80::1%  ", "fe80::1%\n", "fe80::1% \t ", "[fe80::1% ]", "fe80::1%eth0 x"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                normalize_allow_source({"address": bad, "netmask": 64})
        for good in ("fe80::1%eth0", "[fe80::1%12]", " fe80::1%eth0 "):
            self.assertIn("%", normalize_allow_source({"address": good, "netmask": 64})["address"])


class MenuTests(unittest.TestCase):
    """Release zips offer U (the updater) but not D; a git clone keeps both."""

    def test_release_menu(self) -> None:
        import main

        with mock.patch.object(main, "IS_RELEASE", True):
            self.assertEqual(main._normalize_menu_choice("u"), "u")
            self.assertEqual(main._normalize_menu_choice("d"), "")
            self.assertIn("U", main._menu_select_hint())
            self.assertNotIn("D", main._menu_select_hint())
        with mock.patch.object(main, "IS_RELEASE", False):
            self.assertEqual(main._normalize_menu_choice("d"), "d")


if __name__ == "__main__":
    unittest.main()
