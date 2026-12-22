"""Menu C's test login: the values a tool would use, an API login with the rights check, and an SSH login."""
import sys
from typing import Any, Dict

from config import APPGATE_ADMIN_PORT, NTP_SHA384_MIN_PEER
from core.color import bad, caution, good
from core.utils import HaltError, clean_for_terminal, peer_major, print_error
from core.ntp_model import canonical_ntp_key_type
from tools.credentials.rules import FIELD_KEYS


class LoginCheck:
    """Mixed into CredentialsEditor (tools/credentials_editor.py), which provides doc, nav and the shared display helpers."""

    def effective(self, number: int, col: Dict[str, Any]) -> Dict[str, Any]:
        """The values a tool would use for this collective: its own, else Global. Same rule as the loader."""
        eff: Dict[str, Any] = {"index": str(number), "fqdn": str(col.get("fqdn") or "").strip(),
                               "agip": str(col.get("agip") or "").strip()}
        from core.prompts import resolve_field

        for key in FIELD_KEYS:
            # The tools' own rule (collective value, else global), so test login
            # and a tool run always use the same value.
            eff[key] = resolve_field(col, self.doc, key)
        # Own list, global list, or both with the "global" entry: the same
        # merge menu 5 makes, so the SHA384 check sees the servers it will send.
        eff["ntp_servers"] = [row for row, _tag in self._merged_list(col, "ntp_servers")[0]]
        return eff

    def test_login(self, number: int, col: Dict[str, Any]) -> bool:
        """API login and SSH to the Controller with the values in the editor (saved or not). Prints the result; never a secret.

        Uses the tools' own login and SSH code, so the CA file, CNSA_STRICT and
        host-key rules are exactly the same. An unknown SSH host key is offered
        for saving the same way a tool run does.
        """
        eff = self.effective(number, col)
        fqdn = eff["fqdn"]
        print(f"\n      Test login, collective {number} ({clean_for_terminal(fqdn)})")
        api_ok = self._test_api(eff)
        ssh_ok = self._test_ssh(number, eff)
        word = {True: good("OK"), False: bad("FAILED")}
        print(f"      Result: API {word[api_ok]}, SSH {word[ssh_ok]}.")
        return api_ok and ssh_ok

    def _test_api(self, eff: Dict[str, Any]) -> bool:
        """POST /admin/login and log out again. Also checks a SHA384 NTP key against the Controller's API version."""
        if not (eff["api_username"] and eff["api_password"]):
            print_error("E02", "API test skipped: API username or password is not set.")
            return False
        try:
            from api.appgate import AppGateClient

            client = AppGateClient(eff["fqdn"], fallback_ip=eff["agip"])
            client.login(eff["api_username"], eff["api_password"])
        except HaltError:
            return False
        except SystemExit as exc:
            # A package that cannot load stops with E15 (already printed) by
            # exiting; that used to end menu C and lose every unsaved edit.
            if exc.code == 143:  # SIGTERM / SIGHUP: a real exit, not a failed test
                raise
            return False
        except Exception as exc:  # noqa: BLE001 - one failed test must not end the editor
            from core.vendor import is_local_load_error, load_failure_hint

            if getattr(exc, "code", "") in ("E06", "E18") and getattr(exc, "hint", None) is not None:
                # A certificate problem (ControllerTlsError): its own code and next step.
                print_error(exc.code, f"API test: {exc}", exc.hint)
                return False
            if is_local_load_error(exc):
                print_error("E15", f"API test could not load a local file: {exc}",
                            load_failure_hint(exc) + " Nothing was sent to the Controller.")
                return False
            text = str(exc)
            if "No CA file" in text or "not a CA" in text or "Could not verify permissions" in text:
                print_error("E06", f"API test: {exc}", "Use 4) Controller CA file on this collective to install it.")
            elif "HTTP 403" in text:
                from api.appgate import LOGIN_FORBIDDEN_HINT

                print_error("E02", f"API test: {exc}", LOGIN_FORBIDDEN_HINT)
            else:
                print_error("E02", f"API test: {exc}", f"Check the API username and password, and port {APPGATE_ADMIN_PORT} /admin.")
            return False
        print(f"      API login OK (peer API v{client.api_version}).")
        rights_ok = self._report_rights(client)
        # The tools' one version rule: "24.1" is 24, so the SHA384 warning shows
        # here whenever menu 5 would refuse the key (plain int() made it 0 and skipped it).
        peer = peer_major(client.api_version)
        for row in eff["ntp_servers"]:
            if isinstance(row, dict) and canonical_ntp_key_type(row.get("keyType")) == "SHA384" and peer and peer < NTP_SHA384_MIN_PEER:
                print(f"      WARNING: NTP server {clean_for_terminal(str(row.get('hostname')))} uses SHA384, "
                      f"but this Controller is v{peer}; menu 5 will refuse it. Use SHA512.", file=sys.stderr)
        try:
            client.logout()
        except Exception:  # noqa: BLE001 - logout is best effort
            pass
        return rights_ok

    @staticmethod
    def _report_rights(client: Any) -> bool:
        """Print each admin right the tools need (README "API Admin Role"). False when one is known to be missing.

        A right that could not be checked is shown but does not fail the test:
        an older Controller may not list privileges or have every endpoint.
        """
        try:
            rights = client.check_rights()
        except Exception as exc:  # noqa: BLE001 - the login itself already worked
            print(f"      Admin rights: could not check ({type(exc).__name__}).", file=sys.stderr)
            return True
        all_ok = True
        print("      Admin rights the tools need:")
        for item in rights:
            # Padded before coloring so the right names stay in one column.
            mark = {True: good("OK     "), False: bad("MISSING"), None: caution("?      ")}[item["ok"]]
            note = f"  {item['note']}" if item["note"] else ""
            print(f"        {mark} {item['right']}{note}")
            if item["ok"] is False:
                all_ok = False
        try:
            extra = client.extra_privileges()
        except Exception:  # noqa: BLE001 - advisory only; the rights above are the test
            extra = []
        if extra:
            # Advisory, not a failure: the tools still work, but a leaked API
            # password would carry these rights too (least privilege).
            shown = ", ".join(extra[:8]) + (f", +{len(extra) - 8} more" if len(extra) > 8 else "")
            print(f"        {caution('EXTRA  ')} Rights the tools do not use: {shown}")
            print("                Remove them from this user's Admin Role (see the README's API Admin Role table).")
        if not all_ok:
            print_error(
                "E02",
                "API user is missing an admin right the tools need.",
                "Admin Role: View + Edit on Appliance (menus 1, 5, 6), Check Status on Appliance (7.0: appliance health), "
                "View on Site, View on Client Profile (portals).",
            )
        return all_ok

    def _test_ssh(self, number: int, eff: Dict[str, Any]) -> bool:
        """Settle the Controller's SSH address and host key (asking to store a new key), then log in and run `id -un`."""
        if not (eff["ssh_username"] and eff["ssh_password"]):
            print_error("E07", "SSH test skipped: SSH username or password is not set.")
            return False
        try:
            from core.inventory import STATUS_FAILED, Target
            from ssh.client import SSHSession
            from ssh.prime import prime_target_host_keys

            target = Target(
                appliance_id=f"menu-s-{number}",
                hostname=eff["fqdn"],
                ssh_fqdn=eff["fqdn"],
                ssh_ip=eff["agip"],
                collective=number,
                collective_fqdn=eff["fqdn"],
                collective_ip=eff["agip"],
                functions=["controller"],
            )
            prime_target_host_keys([target], [eff])
            if target.status == STATUS_FAILED:
                print_error(target.code or "E07", f"SSH test: {target.error}")
                return False
            user = SSHSession(eff["ssh_username"], eff["ssh_password"]).check_login(target)
        except HaltError:
            return False
        except SystemExit as exc:
            # Same as the API test: an E15 exit fails the test, it must not end menu C.
            if exc.code == 143:
                raise
            return False
        except Exception as exc:  # noqa: BLE001 - one failed test must not end the editor
            from core.vendor import is_local_load_error, load_failure_hint

            if is_local_load_error(exc):
                # A refused or missing local file is not an SSH failure (E07).
                print_error("E15", f"SSH test could not load a local file: {exc}",
                            load_failure_hint(exc) + " Nothing was sent to the Controller.")
                return False
            print_error("E07", f"SSH test: {exc}", "Check the SSH username and password, port 22, and SSHBRUTE on the Controller.")
            return False
        print(f"      SSH login OK as {clean_for_terminal(user) or eff['ssh_username']}.")
        return True

