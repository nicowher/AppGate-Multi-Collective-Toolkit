"""SNMP model rules and the snmpd.conf builder (menu 1's multi-user configuration).

Pure functions only: no Controller, no box. Passphrases here are test values.
"""
import os
import sys
import unittest

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "app"))

from core import snmp_model as sm  # noqa: E402

GOOD_A = "AuthPassphrase-0001"
GOOD_P = "PrivPassphrase-0002"


def _user(**extra):
    """A valid read-only authPriv user, with overrides."""
    row = {"name": "AGAdmin", "auth": GOOD_A, "priv": GOOD_P}
    row.update(extra)
    return row


class RuleTests(unittest.TestCase):
    """What menu C, the load and the PUT accept."""

    def test_valid_user_and_defaults(self) -> None:
        users = sm.parse_users([_user(oids=[".1.3.6.1.2.1.1", "1.3.6.1.2.1.25", "1.3.6.1.2.1.25"])], lab=False)
        u = users[0]
        self.assertEqual((u.access, u.level), ("ro", "priv"))
        self.assertEqual(u.oids, ["1.3.6.1.2.1.1", "1.3.6.1.2.1.25"])
        self.assertEqual((u.auth_name, u.priv_name), ("SHA512", "AES256"))
        self.assertNotIn(GOOD_A, repr(u))

    def test_strict_outside_lab(self) -> None:
        errs = sm.user_errors(_user(access="rw", level="auth", auth_protocol="MD5", priv_protocol="DES"), lab=False)
        text = " ".join(errs)
        for word in ("access rw", "level auth", "auth_protocol MD5", "priv_protocol DES"):
            self.assertIn(word, text)
        self.assertEqual(sm.user_errors(_user(access="rw", level="auth", auth_protocol="MD5", priv_protocol="AES"), lab=True), [])

    def test_short_hash_with_long_cipher_refused_even_in_lab(self) -> None:
        for auth, priv in (("SHA1", "AES256"), ("MD5", "AES192"), ("SHA224", "AES256")):
            self.assertTrue(sm.protocol_errors(auth, priv, lab=True), (auth, priv))
        self.assertEqual(sm.protocol_errors("SHA-256", "AES-128", lab=False), [])

    def test_secrets_never_in_errors(self) -> None:
        errs = sm.user_errors({"name": "x", "auth": "has space in it here", "priv": "has space in it here"}, lab=False)
        self.assertTrue(errs)
        self.assertFalse(any("has space" in e for e in errs))

    def test_duplicate_names_and_bad_oid(self) -> None:
        with self.assertRaises(ValueError):
            sm.parse_users([_user(), _user()], lab=False)
        with self.assertRaises(ValueError):
            sm.parse_users([_user(oids=["IF-MIB"])], lab=False)

    def test_system_templates(self) -> None:
        system = sm.parse_system({"sysLocation": "DC1 {site}", "sysName": "{hostname}", "sysContact": ""})
        self.assertEqual(sm.render_system(system, {"hostname": "box.example", "site": "Lab\n"}),
                         ["sysLocation DC1 Lab", "sysName box.example"])
        for bad in ({"sysName": "{nope}"}, {"sysName": "a{"}, {"sysFoo": "x"}, {"sysName": "a\nb"}):
            with self.assertRaises(ValueError, msg=str(bad)):
                sm.parse_system(bad)

    def test_extra_lines_block_list(self) -> None:
        self.assertEqual(sm.parse_extra_lines(["agentAddress udp:161", "disk / 10%", "agentAddress udp:161"], lab=False),
                         ["agentAddress udp:161", "disk / 10%"])
        for bad in ("extend x /bin/sh", "pass .1 /bin/x", "rouser x priv", "view v included .1", "includeFile /etc/x",
                    "sysName x", "a\nb"):
            self.assertTrue(sm.extra_line_error(bad, lab=True), bad)
        self.assertTrue(sm.extra_line_error("rocommunity public", lab=False))
        self.assertEqual(sm.extra_line_error("rocommunity public", lab=True), "")

    def test_resolve_collective_replaces_global(self) -> None:
        creds = {"snmp_users": [_user()], "snmp_extra_lines": ["disk /"]}
        col = {"snmp_users": [_user(name="Other")]}
        cfg = sm.resolve_snmp(col, creds, lab=False)
        self.assertEqual([u.name for u in cfg.users], ["Other"])
        self.assertEqual(cfg.extra, ["disk /"])


class BuilderTests(unittest.TestCase):
    """The snmpd.conf lines Add and Replace write."""

    def setUp(self) -> None:
        self.cfg = sm.SnmpConfig(
            users=sm.parse_users([_user(oids=["1.3.6.1.2.1.25"]), _user(name="SW", oids=[])], lab=False),
            system=sm.parse_system({"sysLocation": "DC1"}),
            extra=["disk / 10%"],
        )
        self.old = "\n".join([
            "rouser AGAdmin priv -V AGAdmin_view",
            "view AGAdmin_view included .1.3.6.1.2.1.1",
            "rouser Keep priv",
            "sysLocation old",
            "engineIDType 3",
            "# comment",
        ])

    def test_add_merges_view_and_keeps_others(self) -> None:
        keys = {"AGAdmin": ("aa", "bb"), "SW": ("cc", "dd")}
        new, _removed = sm.build_snmpd_conf(self.old, self.cfg, keys, {}, replace=False, engine_line="engineIDType 3")
        self.assertIn("rouser Keep priv", new)
        self.assertIn("view AGAdmin_view included .1.3.6.1.2.1.1", new)
        self.assertIn("view AGAdmin_view included .1.3.6.1.2.1.25", new)
        self.assertIn("rouser AGAdmin priv -V AGAdmin_view", new)
        self.assertIn("rouser SW priv", new)
        self.assertIn("sysLocation DC1", new)
        self.assertNotIn("sysLocation old", new)
        self.assertEqual(new.count("engineIDType 3"), 1)
        self.assertIn("createUser SW SHA512 -l 0xcc AES256 -l 0xdd", new)

    def test_replace_lists_removed_and_hides_keys(self) -> None:
        old = self.old + "\ncreateUser Gone SHA512 -l 0xabc AES256 -l 0xdef"
        new, removed = sm.build_snmpd_conf(old, self.cfg, {}, {}, replace=True, engine_line="engineIDType 3")
        self.assertNotIn("rouser Keep priv", new)
        self.assertEqual(new[-1], "engineIDType 3")
        self.assertIn("rouser Keep priv", removed)
        self.assertNotIn("view AGAdmin_view included .1.3.6.1.2.1.1", new)
        shown = [sm.redact_line(r) for r in removed]
        self.assertIn("createUser Gone (keys hidden)", shown)
        self.assertFalse(any("0xabc" in s for s in shown))

    def test_walk_oid_and_system_warning(self) -> None:
        a, sw = self.cfg.users
        self.assertTrue(a.misses_system())
        self.assertEqual(a.walk_oid(), "1.3.6.1.2.1.25")
        self.assertFalse(sw.misses_system())
        self.assertEqual(sw.walk_oid(), sm.SYSTEM_OID)


class PushAndToolTests(unittest.TestCase):
    """The API push, the key strip, per-user localization, the per-user walk and the loader."""

    def _client(self, conf: str):
        """An AppGateClient whose GET returns one appliance with this snmpd.conf; PUT bodies are recorded."""
        import json
        import api.appgate as appgate

        client = appgate.AppGateClient("ctrl.example.com", api_version="24")
        doc = {"id": "a1", "name": "gw1", "siteName": "Lab", "snmpServer": {"enabled": True, "snmpd.conf": conf}}
        sent = []
        client._get_appliance = lambda _id=None: json.loads(json.dumps(doc))
        client.note_rollback = lambda *a, **k: None
        client._sanitize_appliance_for_put = lambda body: body
        client._assert_put_safe = lambda *a, **k: None
        client._put_appliance_body = lambda body, what="": sent.append(body["snmpServer"]["snmpd.conf"])
        return client, sent

    def test_push_add_and_replace(self) -> None:
        """Add keeps other lines and fills {site}; Replace returns removed lines with keys hidden; no users refused."""
        from api.errors import AppliancePutError
        from unittest import mock

        cfg = sm.SnmpConfig(users=sm.parse_users([_user()], lab=False), system={"sysLocation": "{site} rack"})
        client, sent = self._client("rouser Other priv\ncreateUser Old SHA512 -l 0xaa AES256 -l 0xbb")
        client.push_snmp_config(cfg, {"AGAdmin": ("ab", "cd")}, {"hostname": "gw1.example"}, appliance_id="a1", replace=False)
        conf = sent[-1].splitlines()
        self.assertIn("rouser Other priv", conf)
        self.assertIn("sysLocation Lab rack", conf)
        self.assertIn("createUser AGAdmin SHA512 -l 0xab AES256 -l 0xcd", conf)
        with mock.patch("api.snmp.write_replaced_snapshot", lambda *a, **k: None):
            removed = client.push_snmp_config(cfg, {"AGAdmin": ("ab", "cd")}, {}, appliance_id="a1", replace=True)
        self.assertIn("rouser Other priv", removed)
        self.assertIn("createUser Old (keys hidden)", removed)
        with self.assertRaises(AppliancePutError):
            client.push_snmp_config(sm.SnmpConfig(), {}, {}, appliance_id="a1", replace=True)
        with self.assertRaises(AppliancePutError):
            client.push_snmp_config(cfg, {"AGAdmin": ("zz", "cd")}, {}, appliance_id="a1", replace=False)

    def test_strip_localized_keys_for_every_user(self) -> None:
        client, sent = self._client("createUser A SHA512 -l 0x1 AES256 -l 0x2\ncreateUser B SHA -l 0x3 AES -l 0x4\nrouser A priv")
        client.strip_localized_keys(["A", "B"], appliance_id="a1")
        self.assertEqual(sent[-1], "rouser A priv")

    def test_localize_per_user_algorithms(self) -> None:
        """AES-128 keys are 16 bytes, AES-256 32 bytes; the hash decides the auth key length."""
        from core.snmp_hashgen import SNMPHashGenerator

        gen = SNMPHashGenerator()
        engine = "80001f8803bc24115daa3d"
        u256 = sm.parse_users([_user(auth_protocol="SHA256", priv_protocol="AES128")], lab=False)[0]
        data = gen.generate_hashes(u256.name, u256.auth, u256.priv, engine, hash_algo=u256.auth_info["hash"],
                                   priv_bytes=u256.priv_info["bytes"])
        self.assertEqual((len(data["hashes"]["auth"]), len(data["hashes"]["priv"])), (64, 32))
        with self.assertRaises(ValueError):
            gen.generate_hashes("x", GOOD_A, GOOD_P, engine, hash_algo="sha1", priv_bytes=32, allow_weak=True)

    def test_walk_users_names_failures(self) -> None:
        from unittest import mock
        from core import snmp_validate

        users = sm.parse_users([_user(), _user(name="SW", oids=["1.3.6.1.2.1.25"])], lab=False)
        calls = []

        def fake(self, hosts, user, auth, priv, **kw):
            calls.append((user, kw["oid"], kw["auth_protocol"]))
            return user == "AGAdmin"

        target = type("T", (), {"walk_endpoints": lambda s: ["192.0.2.5"], "engine_id": "", "label": lambda s: "1.box"})()
        with mock.patch.object(snmp_validate.SNMPValidator, "validate_snmp_walk", fake):
            failed = snmp_validate.walk_users(target, users)
        self.assertEqual(failed, ["SW (.1.3.6.1.2.1.25)"])
        self.assertEqual(calls[0], ("AGAdmin", sm.SYSTEM_OID, "SHA512"))

    def test_subtree_check(self) -> None:
        """A walk answer outside the asked subtree, or 'No Such Object', is not success."""
        from core.snmp_validate import SNMPValidator

        v = SNMPValidator()
        v._oid = "1.3.6.1.2.1.25"
        self.assertTrue(v._answered_in_subtree(".1.3.6.1.2.1.25.1.1.0 = Timeticks: (1) 0:00:00.01"))
        self.assertFalse(v._answered_in_subtree(".1.3.6.1.2.1.31.1.1.0 = INTEGER: 1"))
        self.assertFalse(v._answered_in_subtree(".1.3.6.1.2.1.25 = No Such Object available on this agent at this OID"))

    def test_loader_halts_without_users(self) -> None:
        from unittest import mock
        from core import prompts
        from core.utils import HaltError

        cols = [{"index": "1", "fqdn": "ctrl.example.com"}]
        with mock.patch("sys.stderr"):
            with self.assertRaises(HaltError):
                prompts.require_snmp_settings({}, cols)
            with self.assertRaises(HaltError):
                prompts.require_snmp_settings({"snmp_users": [{"name": "x"}]}, cols)
        prompts.require_snmp_settings({"snmp_users": [_user()]}, cols)
        self.assertEqual([u.name for u in cols[0]["snmp"].users], ["AGAdmin"])


class EditorSnmpTests(unittest.TestCase):
    """Menu C's SNMP pages and review."""

    def _editor(self, doc):
        """An editor on a document in memory (nothing read from or written to disk)."""
        from unittest import mock
        from tools import credentials_editor as ce

        with mock.patch.object(ce, "load_document", lambda path: (doc, None)):
            return ce.CredentialsEditor("unused.json")

    def test_review_hides_passphrases(self) -> None:
        from tools import credentials_editor as ce

        before = {"snmp_users": [_user()]}
        after = {"snmp_users": [_user(auth="AnotherAuthPass-01", oids=["1.3.6.1.2.1.25"]), _user(name="New")]}
        text = "\n".join(ce.describe_changes(before, after))
        self.assertIn("AGAdmin: auth: changed (hidden)", text)
        self.assertIn("OID added .1.3.6.1.2.1.25", text)
        self.assertIn("New: added", text)
        for secret in (GOOD_A, GOOD_P, "AnotherAuthPass-01"):
            self.assertNotIn(secret, text)

    def test_review_added_user_without_view(self) -> None:
        """No OIDs reads every MIB, and the review says so (not "0 OID(s)")."""
        from tools import credentials_editor as ce

        text = "\n".join(ce.describe_changes({}, {"snmp_users": [_user(), _user(name="Viewed", oids=["1.3.6.1.2.1.1"])]}))
        self.assertIn("AGAdmin: added (ro priv, no view (reads every MIB)", text)
        self.assertIn("Viewed: added (ro priv, 1 OID(s)", text)
        self.assertNotIn("0 OID(s)", text)

    def test_user_form_checks_each_field(self) -> None:
        """Bad name, short passphrase and bad OID are asked again; outside the lab only ro/priv is offered."""
        import io
        from unittest import mock
        import config
        from tools.credentials import ask as ask_mod

        ed = self._editor({})
        answers = iter(["bad name", "SolarWinds", "", "", "", "", "bad-oid", "1.3.6.1.2.1.25"])
        # Each passphrase is typed twice: a short one, then auth, then priv equal to auth, then a good priv.
        secrets = iter(["short", "short", "AuthPassphrase-0001", "AuthPassphrase-0001",
                        "AuthPassphrase-0001", "AuthPassphrase-0001", "PrivPassphrase-0002", "PrivPassphrase-0002"])
        err = io.StringIO()
        with mock.patch.object(config, "LAB_MODE", False), mock.patch("builtins.input", lambda *_: next(answers)), \
                mock.patch.object(ask_mod, "getpass", lambda *_: next(secrets)), mock.patch("sys.stdout", io.StringIO()), \
                mock.patch("sys.stderr", err):
            row = ed._snmp_user_form({}, set())
        self.assertEqual(row["name"], "SolarWinds")
        self.assertEqual((row["access"], row["level"]), ("ro", "priv"))
        self.assertEqual(row["oids"], ["1.3.6.1.2.1.25"])
        self.assertNotIn("auth_protocol", row)
        text = err.getvalue()
        self.assertIn("User name:", text)
        self.assertIn("needs at least", text)
        self.assertIn("must differ", text)
        self.assertIn("not a numeric OID", text)
        self.assertIn("system group", text)

    def test_extra_page_refuses_blocked_lines(self) -> None:
        import io
        from unittest import mock

        doc = {}
        ed = self._editor(doc)
        # Every prompt ends in input(): A, a refused line, a good line, then B.
        answers = iter(["a", "extend x /bin/sh", "agentAddress udp:161", "b"])
        err = io.StringIO()
        with mock.patch("builtins.input", lambda *_: next(answers)), \
                mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", err):
            ed.snmp_extra_page(doc, "Global defaults")
        self.assertEqual(doc["snmp_extra_lines"], ["agentAddress udp:161"])
        self.assertIn("run programs", err.getvalue())


class FullCheckFixTests(unittest.TestCase):
    """Block-list gap, UTF-16 status line, single-address users and the template message."""

    def test_code_loading_lines_refused(self) -> None:
        for line in ("dlmod foo /tmp/x.so", "perl do '/tmp/x.pl'", "perlInitFile /tmp/x", "agentuser root", "agentgroup 0"):
            self.assertTrue(sm.extra_line_error(line, lab=True), line)

    def test_template_option_message(self) -> None:
        self.assertIn("no format options", sm.system_value_error("sysName", "{hostname!r}"))
        self.assertIn("the placeholders are", sm.system_value_error("sysName", "{nope}"))

    def test_status_line_reads_utf16(self) -> None:
        import json
        import tempfile
        from unittest import mock
        import main

        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "credentials.json")
            with open(path, "wb") as fh:
                fh.write(json.dumps({"collectives": [{"fqdn": "a.example"}, {"fqdn": "b.example"}]}).encode("utf-16"))
            with mock.patch.object(main, "_APP_DIR", os.path.join(tmp, "app")):
                self.assertIn("2 collectives", main._status_line())

    def test_single_address_users(self) -> None:
        """Matching Controller: its users; else global; else the operator picks a collective."""
        from unittest import mock
        from tools import snmp_walk

        creds = {"collectives": [{"fqdn": "ctrl-a.example", "snmp_users": [_user(name="A")]},
                                 {"fqdn": "ctrl-b.example", "snmp_users": [_user(name="B")]}]}
        self.assertEqual([u.name for u in snmp_walk._users_for_address(creds, "CTRL-A.example")], ["A"])
        with mock.patch("builtins.input", lambda *_: "2"), mock.patch("sys.stdout"):
            self.assertEqual([u.name for u in snmp_walk._users_for_address(creds, "box.example")], ["B"])
        creds["snmp_users"] = [_user(name="G")]
        self.assertEqual([u.name for u in snmp_walk._users_for_address(creds, "box.example")], ["G"])


if __name__ == "__main__":
    unittest.main()
