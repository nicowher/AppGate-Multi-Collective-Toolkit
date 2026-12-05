"""Menu 5 (NTP): keyed line, version 4 on 7.0, servers given by name, kept servers.

Temporary files and scripted input only; no Controller or SSH host.
"""
import io
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "app"))

from core.inventory import STATUS_FAILED, STATUS_OK, Target  # noqa: E402



def _box(collective: int, aid: str, status: str) -> Target:
    """A minimal appliance in one collective with a run status."""
    t = Target(appliance_id=aid, hostname=aid, collective=collective)
    t.status = status
    return t


class NtpKeyLineTests(unittest.TestCase):
    """Menu 5 step 4: pull, restart, confirm the customization's keyed line, then require authenticated sync."""

    LINE = "server 192.0.2.99 key 99 iburst maxpoll 10 version 4"
    SYNCED = ("Remote address  : 192.0.2.99\nLeap status     : Normal\nStratum         : 3\n"
              "Authenticated   : {auth}\nTotal TX        : 4\nTotal RX        : 4\nTotal valid RX  : 4\n")

    def test_has_key_line(self) -> None:
        """The live line matches; a line without the key, another key number or no version 4 does not."""
        from tools import ntp

        self.assertTrue(ntp._has_key_line(self.LINE, "192.0.2.99", "99"))
        self.assertFalse(ntp._has_key_line("server 192.0.2.99 iburst", "192.0.2.99", "99"))
        self.assertFalse(ntp._has_key_line(self.LINE, "192.0.2.99", "7"))
        self.assertFalse(ntp._has_key_line("server 192.0.2.99 key 99 iburst", "192.0.2.99", "99"))

    def _run(self, conf_seq, auth="Yes", keyed=True):
        """Run step 4 on one fake box; conf_seq is what chrony.conf shows after each restart."""
        from tools import ntp
        import ssh.client as sc

        calls = {"pull": 0, "restart": 0}
        conf = iter(conf_seq)

        class _FakeNtp:
            """A box whose customization adds the keyed line only once the key has arrived."""

            def __init__(self, user, password):
                pass

            def pull_configuration(self, t):
                calls["pull"] += 1
                return "Pulling appliance configuration from controller"

            def restart_customization(self, t):
                calls["restart"] += 1

            def chrony_server_lines(self, t):
                return next(conf)

            def burst(self, t):
                return "200 OK"

            def ntpdata_each(self, t, servers):
                return {s["hostname"]: self.SYNCED for s in servers}

        _FakeNtp.SYNCED = self.SYNCED.format(auth=auth)
        server = {"hostname": "192.0.2.99", "keyType": "SHA512", "keyNo": "99", "key": "k"} if keyed             else {"hostname": "192.0.2.99"}
        cols = [{"index": "1", "ssh_username": "cz", "ssh_password": "x", "ntp_servers": [server]}]
        # Step 3 (the PUT) already marked the box OK; step 4 only marks failures.
        box = _box(1, "b1", STATUS_OK)
        with mock.patch.object(ntp, "NtpSsh", _FakeNtp), mock.patch.object(ntp.time, "sleep", lambda s: None),                 mock.patch.object(ntp, "NTP_VERIFY_DELAY", 0), mock.patch.object(ntp, "NTP_VERIFY_TIMEOUT", 0),                 mock.patch.object(ntp, "NTP_KEY_LINE_ATTEMPTS", 3),                 mock.patch.object(sc, "_auth_retry_allowed", lambda: False),                 mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            ntp._restart_and_verify([box], {}, cols)
        return box, calls

    def test_line_appears_on_second_attempt(self) -> None:
        """Missing after the first restart, present after the second: pulled and restarted twice, then OK."""
        box, calls = self._run(["server 192.0.2.99 iburst", self.LINE])
        self.assertEqual((calls["pull"], calls["restart"]), (2, 2))
        self.assertEqual(box.status, STATUS_OK)

    def test_line_never_appears(self) -> None:
        """Never added: the box fails E17 with the customization named, after the set number of attempts."""
        box, calls = self._run(["server 192.0.2.99 iburst"] * 3)
        self.assertEqual(calls["restart"], 3)
        self.assertEqual((box.status, box.code), (STATUS_FAILED, "E17"))
        self.assertIn("customization did not add the keyed NTP line", box.error + box.detail)

    def test_in_sync_but_not_authenticated(self) -> None:
        """The keyed line is there but chrony syncs without the key: fails instead of passing."""
        box, _ = self._run([self.LINE], auth="No")
        self.assertEqual(box.status, STATUS_FAILED)
        self.assertIn("not authenticated", box.error + box.detail)

    def test_line_without_version_goes_to_auth_check(self) -> None:
        """Keyed line without version 4: not re-pulled; authenticated sync passes, otherwise the version is named."""
        from tools import ntp

        bare = "server 192.0.2.99 key 99 iburst"
        self.assertEqual(ntp._key_line_state(bare, "192.0.2.99", "99"), "no-version")
        self.assertEqual(ntp._key_line_state(self.LINE, "192.0.2.99", "99"), "ok")
        self.assertEqual(ntp._key_line_state("server 192.0.2.99 iburst", "192.0.2.99", "99"), "missing")
        box, calls = self._run([bare])
        self.assertEqual((calls["pull"], calls["restart"]), (1, 1))
        self.assertEqual(box.status, STATUS_OK)
        box, _ = self._run([bare], auth="No")
        self.assertEqual((box.status, box.code), (STATUS_FAILED, "E17"))
        self.assertIn("no 'version 4'", box.error + box.detail)
        self.assertNotIn("customization did not add", box.error + box.detail)

    def test_no_key_works_as_before(self) -> None:
        """A server without a key: one pull and restart, no line check, in sync = OK."""
        box, calls = self._run([], auth="No", keyed=False)
        self.assertEqual((calls["pull"], calls["restart"]), (1, 1))
        self.assertEqual(box.status, STATUS_OK)


class NtpVersionTests(unittest.TestCase):
    """7.0 (v25): keyed servers get version 4 in the PUT; 6.7 (v24) does not; unmanaged fields are kept."""

    def _put(self, peer: str, existing: list, overwrite: bool = True) -> list:
        """Run update_ntp_servers on a fake appliance and return the servers it would PUT."""
        import api.appgate as appgate
        import api.ntp as ntp_api

        client = appgate.AppGateClient("ctrl.example.com", api_version=peer)
        sent = {}
        appliance = {"id": "a1", "name": "box", "ntp": {"servers": existing}}
        with mock.patch.object(client, "_get_appliance", lambda aid: json.loads(json.dumps(appliance))),                 mock.patch.object(client, "note_rollback", lambda *a, **k: None),                 mock.patch.object(ntp_api, "write_replaced_snapshot", lambda *a, **k: None),                 mock.patch.object(client, "_sanitize_appliance_for_put", lambda body: body),                 mock.patch.object(client, "_assert_put_safe", lambda *a, **k: None),                 mock.patch.object(client, "_put_appliance_body", lambda body, what: sent.update(body=body)),                 mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            client.update_ntp_servers("a1", [
                {"hostname": "192.0.2.99", "keyType": "SHA512", "keyNo": "99", "key": "abcd"},
                {"hostname": "192.0.2.50"},
            ], overwrite=overwrite)
        return sent["body"]["ntp"]["servers"]

    def test_v25_keyed_gets_version_4(self) -> None:
        """Only the keyed server gets version 4 on a v25 Controller."""
        rows = {r["hostname"]: r for r in self._put("25", [])}
        self.assertEqual(rows["192.0.2.99"].get("version"), 4)
        self.assertNotIn("version", rows["192.0.2.50"])

    def test_v24_never_gets_version(self) -> None:
        """A v24 Controller has no such field, so it is never sent."""
        rows = self._put("24", [])
        self.assertTrue(all("version" not in r for r in rows))

    def test_overwrite_keeps_unmanaged_fields(self) -> None:
        """A version (or any other field) already on a kept server survives an Overwrite; a dropped server is gone."""
        existing = [{"hostname": "192.0.2.50", "version": 4, "extra": "x"}, {"hostname": "192.0.2.77"}]
        rows = {r["hostname"]: r for r in self._put("24", existing)}
        self.assertEqual(rows["192.0.2.50"].get("version"), 4)
        self.assertEqual(rows["192.0.2.50"].get("extra"), "x")
        self.assertNotIn("192.0.2.77", rows)

    def test_v25_step4_skips_line_check(self) -> None:
        """On a v25 box step 4 never looks for the 6.7 customization line; authenticated sync passes it."""
        from tools import ntp
        import ssh.client as sc

        class _FakeNtp:
            """A 7.0 box: no customization line to read."""

            def __init__(self, user, password):
                pass

            def pull_configuration(self, t):
                return "ok"

            def restart_customization(self, t):
                return ""

            def chrony_server_lines(self, t):
                raise AssertionError("line check must not run on v25")

            def burst(self, t):
                return "200 OK"

            def ntpdata_each(self, t, servers):
                return {s["hostname"]: NtpKeyLineTests.SYNCED.format(auth="Yes") for s in servers}

        cols = [{"index": "1", "ssh_username": "cz", "ssh_password": "x",
                 "ntp_servers": [{"hostname": "192.0.2.99", "keyType": "SHA512", "keyNo": "99", "key": "k"}]}]
        box = _box(1, "b1", STATUS_OK)
        v25 = type("Client", (), {"api_version": "25", "strip_ntp_keys": lambda self, aid: False})()
        with mock.patch.object(ntp, "NtpSsh", _FakeNtp), mock.patch.object(ntp.time, "sleep", lambda s: None),                 mock.patch.object(ntp, "NTP_VERIFY_DELAY", 0), mock.patch.object(ntp, "NTP_VERIFY_TIMEOUT", 0),                 mock.patch.object(sc, "_auth_retry_allowed", lambda: False),                 mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()):
            ntp._restart_and_verify([box], {1: v25}, cols)
        self.assertEqual(box.status, STATUS_OK)


class NtpNameAndKeptTests(unittest.TestCase):
    """Servers given by name are checked at chrony's address; kept servers are re-checked."""

    NAMED = "\n".join([
        "MS Name/IP address         Stratum Poll Reach LastRx Last sample",
        "=" * 79,
        "^* time.example.com              1   6   377    35   +1us[ +2us] +/-  10ms",
        "^- 192.0.2.10                    2   6   377    35   +1us[ +2us] +/-  10ms",
        "^? a-very-long-server-name-th>   2   6   377    35   +1us[ +2us] +/-  10ms",
    ])

    NUMERIC = "\n".join([
        "MS Name/IP address         Stratum Poll Reach LastRx Last sample",
        "=" * 79,
        "^* 192.0.2.4                     1   6   377    35   +1us[ +2us] +/-  10ms",
        "^- 192.0.2.10                    2   6   377    35   +1us[ +2us] +/-  10ms",
        "^? 2001:db8::5                   2   6   377    35   +1us[ +2us] +/-  10ms",
    ])

    def test_source_addresses(self) -> None:
        """A name maps to the address chrony resolved; a cut name by prefix; a changed table gives nothing."""
        from ssh.ntp import source_addresses

        self.assertEqual(source_addresses(self.NAMED, self.NUMERIC, "TIME.example.com"), ["192.0.2.4"])
        self.assertEqual(source_addresses(self.NAMED, self.NUMERIC, "a-very-long-server-name-that-is-cut.example"),
                         ["2001:db8::5"])
        self.assertEqual(source_addresses(self.NAMED, self.NUMERIC, "other.example"), [])
        short = self.NUMERIC.rsplit("\n", 1)[0]
        self.assertEqual(source_addresses(self.NAMED, short, "time.example.com"), [])

    def test_ntpdata_queries_resolved_address(self) -> None:
        """ntpdata asks chronyc about the resolved address, never the name, and the name stays in the output."""
        from ssh.ntp import NtpSsh

        cmds = []

        def fake_run(client, cmd, **kw):
            cmds.append(cmd)
            if "-N sources" in cmd:
                return self.NAMED
            if "-n sources" in cmd:
                return self.NUMERIC
            return "Leap status     : Normal"

        session = NtpSsh("cz", "pw")
        with mock.patch.object(session, "_run", fake_run), \
                mock.patch.object(session, "_with_ssh_endpoints", lambda host, fn, error="": fn(None)):
            out = session.ntpdata("box", [{"hostname": "time.example.com"}])
        self.assertIn("sudo -S chronyc ntpdata 192.0.2.4", cmds)
        self.assertFalse(any(c.endswith("ntpdata time.example.com") for c in cmds))
        self.assertIn("time.example.com", out)

    def test_kept_servers_and_warning(self) -> None:
        """Kept rows are those not in credentials.json; a silent kept server is named, a healthy one is not."""
        from tools import ntp as nt

        merged = [{"hostname": "192.0.2.99", "keyType": "SHA256", "keyNo": 99},
                  {"hostname": "time.example.com"}, {"hostname": "ntp2.example.com"}]
        kept = nt._kept_servers(merged, [{"hostname": "TIME.example.com"}])
        self.assertEqual([k["hostname"] for k in kept], ["192.0.2.99", "ntp2.example.com"])
        good = "Leap status     : Normal\nStratum         : 2\nAuthenticated   : Yes\nTotal valid RX  : 3\n"

        class Session:
            """192.0.2.99 answers and is authenticated; ntp2 never answers."""

            def ntpdata_each(self, target, rows):
                return {r["hostname"]: (f"{r['hostname']}\n{good}" if r["hostname"] == "192.0.2.99"
                                        else f"{r['hostname']}\nStratum         : 0\n") for r in rows}

        box = _box(1, "a1", "ok")
        with mock.patch.object(nt.time, "sleep", lambda s: None):
            silent = nt._kept_not_answering(Session(), box, kept, deadline=0, interval=1)
        self.assertEqual(silent, ["ntp2.example.com"])


if __name__ == "__main__":
    unittest.main()
