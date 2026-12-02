"""Menu 4 (SSH password): per-collective save, same-password stragglers, the STIG check.

Temporary files and scripted input only; no Controller or SSH host.
"""
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "app"))

import config  # noqa: E402
from core.inventory import STATUS_FAILED, STATUS_OK, Target  # noqa: E402



def _box(collective: int, aid: str, status: str) -> Target:
    """A minimal appliance in one collective with a run status."""
    t = Target(appliance_id=aid, hostname=aid, collective=collective)
    t.status = status
    return t


class CzPasswordSaveTests(unittest.TestCase):
    """A failed box in one collective must not stop the save for a collective whose boxes all changed."""

    def test_other_collective_failure_does_not_block(self) -> None:
        """Collective 2 fully changed -> recorded; collective 1 had a failed box -> left alone."""
        from tools import cz_password as cz

        from core.fileperm import restrict_to_owner

        folder = tempfile.mkdtemp()
        restrict_to_owner(folder, directory=True)  # the save checks the new file is owner-only
        try:
            path = os.path.join(folder, "credentials.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump({"ssh_password": "old", "ssh_password_new": "NEW",
                           "collectives": [{"fqdn": "a.example"}, {"fqdn": "b.example"}]}, fh)
            cols = [{"index": "1", "fqdn": "a.example", "ssh_password_new": "NEW"},
                    {"index": "2", "fqdn": "b.example", "ssh_password_new": "NEW"}]
            boxes = [_box(1, "a1", STATUS_FAILED), _box(2, "b1", STATUS_OK), _box(2, "b2", STATUS_OK)]
            import tools.credentials.rules as rules

            # The save backs up the old file; keep that out of the real backup folder.
            with mock.patch.object(cz, "CREDENTIALS_PATH", path),                     mock.patch.object(rules, "BACKUP_FOLDER", os.path.join(folder, "backups")),                     mock.patch("sys.stderr", io.StringIO()):
                cz._save_passwords({}, cols, boxes, boxes)
            with open(path, encoding="utf-8") as fh:
                saved = json.load(fh)
            self.assertEqual(saved["collectives"][1].get("ssh_password"), "NEW")
            self.assertNotIn("ssh_password", saved["collectives"][0])
            self.assertEqual(saved["ssh_password"], "old")
        finally:
            shutil.rmtree(folder, ignore_errors=True)


class SamePasswordRunTests(unittest.TestCase):
    """Menu 4 with ssh_password == ssh_password_new: boxes on it are skipped, a rejecting box is fixed after the prompt."""

    def _run(self, boxes, box_passwords, typed, col_pw="Target-Pass-12345!", new_pw="Target-Pass-12345!"):
        """Run menu 4's live step on fake boxes; box_passwords maps appliance id -> the password the box has."""
        from tools import cz_password as cz
        import ssh.client as sc

        changed = []

        class _FakeCz:
            """Stands in for SSH: logs in only with the box's current password."""

            def __init__(self, user, password):
                self.password = password

            def check_login(self, target, error="x"):
                if box_passwords[target.appliance_id] != self.password:
                    raise ValueError(f"{error} (auth) ({target.appliance_id})")
                return "cz"

            def set_password(self, target, new):
                if box_passwords[target.appliance_id] != self.password:
                    raise ValueError(f"cz password change failed (auth) ({target.appliance_id})")
                box_passwords[target.appliance_id] = new
                changed.append(target.appliance_id)
                return "STEP_DONE"

            def verify_login(self, target):
                return box_passwords[target.appliance_id] == self.password

        cols = [{"index": "1", "fqdn": "a.example", "ssh_username": "cz",
                 "ssh_password": col_pw, "ssh_password_new": new_pw}]
        with mock.patch.object(cz, "CzPassword", _FakeCz),                 mock.patch.object(cz, "iter_primed_targets", lambda t, c: iter(t)),                 mock.patch.object(cz, "CZ_PASSWORD_VERIFY_DELAY", 0),                 mock.patch.object(sc, "prompt_retry_ssh_password", side_effect=typed),                 mock.patch.object(sc, "_auth_retry_allowed", lambda: True),                 mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            cz._apply_live(boxes, cols)
        return changed

    def test_same_password_skips_and_fixes_stragglers(self) -> None:
        """b1 already has it (no change); b2 rejects it, the typed password logs in and the new one is set."""
        b1 = _box(1, "b1", "pending")
        b2 = _box(1, "b2", "pending")
        pw = {"b1": "Target-Pass-12345!", "b2": "Old-Pass-0000!"}
        changed = self._run([b1, b2], pw, typed=["Old-Pass-0000!"])
        self.assertEqual(changed, ["b2"])
        self.assertEqual((b1.status, b2.status), (STATUS_OK, STATUS_OK))
        self.assertEqual(pw, {"b1": "Target-Pass-12345!", "b2": "Target-Pass-12345!"})

    def test_wrong_typed_password_fails_that_box_only(self) -> None:
        """A wrong answer at the prompt leaves that box failed and unchanged; the other box is still fine."""
        b1 = _box(1, "b1", "pending")
        b2 = _box(1, "b2", "pending")
        pw = {"b1": "Target-Pass-12345!", "b2": "Old-Pass-0000!"}
        changed = self._run([b1, b2], pw, typed=["Wrong-Guess-111!"])
        self.assertEqual(changed, [])
        self.assertEqual((b1.status, b2.status), (STATUS_OK, STATUS_FAILED))

    def test_normal_rotation_unchanged(self) -> None:
        """A new password different from the current one is set on every box, as before."""
        b1 = _box(1, "b1", "pending")
        pw = {"b1": "Old-Pass-0000!"}
        changed = self._run([b1], pw, typed=[], col_pw="Old-Pass-0000!", new_pw="New-Pass-99999!")
        self.assertEqual(changed, ["b1"])
        self.assertEqual(b1.status, STATUS_OK)


class Menu4StigTests(unittest.TestCase):
    """A non-STIG new password stops menu 4 before login."""

    def test_menu4_refuses_non_stig_password(self) -> None:
        """LAB_MODE off: a weak ssh_password_new stops with E21 naming the collective; LAB_MODE on: allowed."""
        from core.utils import HaltError
        from tools import cz_password as cz

        cols = [{"index": "2", "fqdn": "b.example", "ssh_password_new": "weakpass"}]
        with mock.patch.object(config, "LAB_MODE", False), mock.patch("sys.stderr", io.StringIO()) as err:
            with self.assertRaises(HaltError):
                cz._require_stig_new_passwords(cols)
        self.assertIn("collective 2 (b.example)", err.getvalue())
        self.assertNotIn("weakpass", err.getvalue())
        with mock.patch.object(config, "LAB_MODE", True):
            cz._require_stig_new_passwords(cols)
        with mock.patch.object(config, "LAB_MODE", False):
            cz._require_stig_new_passwords([{"index": "1", "fqdn": "a", "ssh_password_new": "Strong-Pass-12345!"}])


if __name__ == "__main__":
    unittest.main()
