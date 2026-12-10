"""Menu C's collectives: the table, add, one collective's page, what the tools will use, and the CA import."""
import os
import sys
from typing import Any, Dict, List, Optional, Tuple

from core.color import dim
from core.fileperm import FilePermError
from core.snmp_model import redact_line
from core.overrides import has_global_slot, split_global
from core.utils import clean_for_terminal, confirm_typed_word, print_error
from core.screen import page
from tools.credentials.ask import _ask, _pick
from tools.credentials.rules import (
    CLEAR_WORD,
    DELETE_WORD,
    FIELDS,
    FIELD_KEYS,
    field_error,
    field_hint,
)


class CollectivePages:
    """Mixed into CredentialsEditor (tools/credentials_editor.py), which provides doc, nav and the shared display helpers."""

    def collectives_page(self) -> None:
        """1) View configured, 2) Add, B) Back."""
        while True:
            count = len(self._rows())
            page("creds:collectives")
            print("\n  Collectives")
            print(f"   1) View configured ({count} collective{'s' if count != 1 else ''})")
            print("   2) Add")
            print("   B) Back")
            print(self.NAV_LINE)
            choice = _pick("Select 1, 2, B, V, S or Q: ", ["1", "2", "b", "v", "s", "q"])
            if choice == "b":
                return
            if self.nav(choice):
                continue
            if choice == "1":
                self.view_collectives()
            else:
                self.add_collective()

    def _rows(self) -> List[Tuple[int, Dict[str, Any]]]:
        """(display number, row) for every collective row that is an object."""
        return [(i, col) for i, col in enumerate(self.collectives(), 1) if isinstance(col, dict)]

    def _overrides(self, col: Dict[str, Any]) -> str:
        """Names of the fields this collective sets itself, for the table."""
        names = [key for key in FIELD_KEYS if isinstance(col.get(key), str) and col[key].strip()]
        # A list with the "global" entry adds to the global one; "+global" says so.
        for key in ("ntp_servers", "snmp_users", "snmp_extra_lines"):
            include, own = split_global(col.get(key))
            if include:
                names.append(f"{key} (+global)")
            elif own:
                names.append(key)
        allow = col.get("allowed_sources")
        if has_global_slot(allow):
            names.append("allowed_sources (+global)")
        elif self._allow_count(allow):
            names.append("allowed_sources")
        if self._snmp_count(col.get("snmp_system")):
            names.append("snmp_system")
        return ", ".join(names) or "none (all global)"

    def view_collectives(self) -> None:
        """Table of number, FQDN, IP and overrides. A number opens that collective; T tests every one."""
        while True:
            rows = self._rows()
            page("creds:configured")
            print("\n  Configured collectives")
            if not rows:
                print("      (none yet; use 2) Add)")
                return
            print(f"   {'#':>2}  {'Controller FQDN':<32} {'IP':<18} Overrides")
            for i, col in rows:
                fqdn = clean_for_terminal(str(col.get("fqdn") or ""))[:32]
                agip = clean_for_terminal(str(col.get("agip") or ""))[:18]
                print(f"   {i:>2}  {fqdn:<32} {agip:<18} {self._overrides(col)}")
            print("   T) Test login on all   B) Back")
            print(self.NAV_LINE)
            choice = _ask("Select a number, T, B, V, S or Q: ").lower()
            if choice == "b":
                return
            if self.nav(choice):
                continue
            if choice == "t":
                for i, col in rows:
                    self.test_login(i, col)
                continue
            numbers = {str(i): col for i, col in rows}
            if choice in numbers:
                self.collective_page(int(choice), numbers[choice])
                continue
            print("      Invalid choice.", file=sys.stderr)

    def _fqdn_taken(self, fqdn: str, skip: Optional[Dict[str, Any]] = None) -> bool:
        """True when another collective already uses this FQDN (tools stop with E05 on a duplicate)."""
        for _i, col in self._rows():
            if col is not skip and str(col.get("fqdn") or "").strip().lower() == fqdn.lower():
                return True
        return False

    def _ask_fqdn(self, current: str, skip: Optional[Dict[str, Any]]) -> str:
        """FQDN prompt with the host check and the duplicate check.

        Enter or B keeps the current value; with no current value both return
        "" (cancel). B is "back" on every other menu C page, so it must not be
        refused here as a bad FQDN.
        """
        print(f"      {field_hint('fqdn')}")
        hint = f"[{current}] (Enter or B keeps)" if current else "[Enter or B cancels]"
        while True:
            raw = _ask(f"      Controller FQDN {hint}: ")
            if raw.lower() == "b":
                return current
            value = raw or current
            if not value:
                return ""
            problem = field_error("fqdn", value, {}, self.doc)
            if problem:
                print(f"      FQDN: {problem}.", file=sys.stderr)
                continue
            if self._fqdn_taken(value, skip):
                print("      Another collective already uses that FQDN.", file=sys.stderr)
                continue
            return value

    def _ask_agip(self, current: str) -> str:
        """Controller IP prompt. Enter or B keeps (B is "back" everywhere else in menu C); 'clear' removes it."""
        print(f"      {field_hint('agip')}")
        while True:
            raw = _ask(f"      Controller IP [{current or 'none'}] (Enter or B keeps, '{CLEAR_WORD}' empties): ")
            if not raw or raw.lower() == "b":
                return current
            if raw.lower() == CLEAR_WORD:
                return ""
            problem = field_error("agip", raw, {}, self.doc)
            if not problem:
                return raw
            print(f"      Controller IP: {problem}.", file=sys.stderr)

    def add_collective(self) -> None:
        """New collective: FQDN (required, unique) and IP. Everything else inherits Global until set."""
        page("creds:add")
        print("\n  Add a collective")
        fqdn = self._ask_fqdn("", None)
        if not fqdn:
            print("      Not added.")
            return
        agip = self._ask_agip("")
        row: Dict[str, Any] = {"fqdn": fqdn}
        if agip:
            row["agip"] = agip
        self.collectives().append(row)
        print(f"      Added collective {len(self.collectives())}: {fqdn}. Other fields inherit Global until set.")
        note = self.missing_ca_note(row)
        if note:
            print(f"      {note}")

    def collective_page(self, number: int, col: Dict[str, Any]) -> None:
        """One collective: FQDN, IP, overrides, test login, CA file, delete."""
        while True:
            fqdn = clean_for_terminal(str(col.get("fqdn") or ""))
            page(f"creds:collective:{number}")
            print(f"\n  Collective {number}: {fqdn}")
            print(f"   1) Controller FQDN      {fqdn or 'empty'}")
            print(f"   2) Controller IP        {clean_for_terminal(str(col.get('agip') or '')) or 'none'}")
            print(f"   3) Overrides >          {self._overrides(col)}")
            print(f"   4) Controller CA file   {self._ca_status(col)}")
            print("   E) What the tools will use   T) Test login   D) Delete this collective   B) Back")
            print(self.NAV_LINE)
            choice = _pick("Select 1-4, E, T, D, B, V, S or Q: ", ["1", "2", "3", "4", "e", "t", "d", "b", "v", "s", "q"])
            if choice == "b":
                return
            if self.nav(choice):
                continue
            if choice == "1":
                col["fqdn"] = self._ask_fqdn(str(col.get("fqdn") or ""), col)
            elif choice == "2":
                agip = self._ask_agip(str(col.get("agip") or ""))
                if agip:
                    col["agip"] = agip
                else:
                    col.pop("agip", None)
            elif choice == "3":
                self.fields_page(col, f"Collective {number} ({fqdn}) overrides", collective=True)
            elif choice == "4":
                self.ca_import(col)
            elif choice == "e":
                self.show_effective(number, col)
            elif choice == "t":
                self.test_login(number, col)
            elif choice == "d":
                # Asks again on a typo; Q, N or Enter cancels (before, one typo backed out).
                if confirm_typed_word(
                    f"      Type {DELETE_WORD} to remove collective {number} ({fqdn}), or Q to cancel: ", DELETE_WORD
                ):
                    self.collectives().remove(col)
                    print(f"      Collective {number} removed (saved only when you save).")
                    return

    def show_effective(self, number: int, col: Dict[str, Any]) -> None:
        """Read-only: every value a tool will use for this collective, and whether it is the collective's own or inherited from Global.

        The same rules the tools apply (a field: own value else Global; a list
        or map: the collective's own when it sets one, else Global's; with the
        "global" entry, Global's plus its own), so the operator does not have
        to work out inheritance from two pages. Each merged row is tagged own
        or global. Secrets show only set / empty. Includes unsaved edits.
        """
        from core.prompts import resolve_allowed_sources

        def source(key: str) -> str:
            own = col.get(key)
            return "own" if own not in (None, "", [], {}) else "global"

        def pick(key: str, empty: Any) -> Any:
            return col.get(key) if source(key) == "own" else self.doc.get(key, empty)

        print(f"\n  Collective {number} ({clean_for_terminal(str(col.get('fqdn') or ''))}): what the tools will use")
        for key, label, secret in FIELDS:
            bucket = col if source(key) == "own" else self.doc
            print(f"   {label:<30} {self._display(bucket, key, secret)}  {dim(source(key))}")
        rows, where = self._merged_list(col, "ntp_servers")
        print(f"   {'NTP servers':<30} {len(rows)} server(s)  {dim(where)}")
        for row, tag in rows:
            print(f"      {self._ntp_line(row)}  {dim(tag)}")
        own_allow = col.get("allowed_sources")
        allow = resolve_allowed_sources(col, self.doc)
        where = ("global + own" if has_global_slot(own_allow) else
                 "own" if isinstance(own_allow, dict) and own_allow else "global")
        print(f"   {'Allowed sources':<30} {self._allow_count(allow)} row(s)  {dim(where)}")
        for kind, block in (allow.items() if isinstance(allow, dict) else []):
            own_block = own_allow.get(kind) if isinstance(own_allow, dict) else None
            for slot, slot_rows in (block.items() if isinstance(block, dict) else []):
                own_rows = own_block.get(slot) if isinstance(own_block, dict) else None
                own_rows = own_rows if isinstance(own_rows, list) else []
                if isinstance(slot_rows, list) and slot_rows:
                    # Tag rows only when the map is merged; otherwise the header says it all.
                    shown = ", ".join(
                        self._allow_line(r) + (f" {dim('own' if any(r is o for o in own_rows) else 'global')}"
                                               if where == "global + own" else "")
                        for r in slot_rows)
                    print(f"      {clean_for_terminal(str(kind))} > {clean_for_terminal(str(slot))}: {shown}")
        users, where = self._merged_list(col, "snmp_users")
        print(f"   {'SNMP users':<30} {len(users)} user(s)  {dim(where)}")
        for row, tag in users:
            print(f"      {self._snmp_user_line(row)}  {dim(tag)}")
        system = pick("snmp_system", {})
        system = system if isinstance(system, dict) else {}
        print(f"   {'SNMP system info':<30} {self._snmp_count(system)} value(s)  {dim(source('snmp_system'))}")
        for key, value in system.items():
            if isinstance(value, str) and value.strip():
                print(f"      {clean_for_terminal(str(key))} {clean_for_terminal(value)[:80]}")
        extra, where = self._merged_list(col, "snmp_extra_lines")
        print(f"   {'SNMP extra lines':<30} {len(extra)} line(s)  {dim(where)}")
        for line, tag in extra:
            # Community strings and createUser keys hidden (redact_line), as in the backup.
            print(f"      {clean_for_terminal(redact_line(str(line)))[:90]}  {dim(tag)}")
        _ask("      Enter to go back: ")

    @staticmethod
    def missing_ca_note(col: Dict[str, Any]) -> str:
        """Advice when no CA file exists for the collective's FQDN or IP, else "".

        A new collective used to be added and saved with no word about its CA
        file; the operator found out from the E06 at the next tool run. Login
        accepts either file, so only both missing is reported. Advice only.
        """
        from core.ca_pin import ca_candidates

        fqdn = str(col.get("fqdn") or "").strip()
        hosts = [h for h in (fqdn, str(col.get("agip") or "").strip()) if h]
        try:
            if any(os.path.isfile(p) for h in hosts for p in ca_candidates(h)):
                return ""
            expected = os.path.basename(ca_candidates(fqdn or hosts[0])[0]) if hosts else ""
        except Exception:  # noqa: BLE001 - a name clash is shown on the collective page
            return ""
        if not expected:
            return ""
        # print(f"DEBUG creds editor: no CA file for {fqdn or hosts[0]}")
        return (f"No CA file yet for {clean_for_terminal(fqdn or hosts[0])}: put the root CA of the certificate the "
                f"Controller presents on its admin port (the Appgate SDP CA with AppGate's default admin certificate) at "
                f"certs/{expected}, or use 4) Controller CA file on its page. Tools stop with E06 until then.")

    @staticmethod
    def _ca_status(col: Dict[str, Any]) -> str:
        """found / missing, from the same file names login looks for."""
        from core.ca_pin import ca_candidates

        fqdn = str(col.get("fqdn") or "").strip()
        if not fqdn:
            return "set the FQDN first"
        try:
            path = ca_candidates(fqdn)[0]
        except Exception as exc:  # noqa: BLE001 - a name clash is shown, not fatal here
            return f"cannot check ({exc})"
        return f"found ({os.path.basename(path)})" if os.path.isfile(path) else f"missing (expected certs/{os.path.basename(path)})"

    def ca_import(self, col: Dict[str, Any]) -> None:
        """Copy an exported Controller CA into certs/ under the expected name, after the login checks."""
        from core.ca_pin import CaPinError, install_ca_file

        fqdn = str(col.get("fqdn") or "").strip()
        if not fqdn:
            print("      Set the Controller FQDN first.", file=sys.stderr)
            return
        print(f"      CA file: {self._ca_status(col)}")
        print("      Export the CA from the Controller Admin UI (the .cer), then give its full path here.")
        source = _ask("      Path to the CA .cer/.pem (Enter cancels): ").strip('"')
        if not source:
            return
        if not os.path.isfile(source):
            print("      No file at that path.", file=sys.stderr)
            return
        try:
            # Shown before it is installed, the way sdpctl shows it at configure:
            # compare the thumbprint with the CA in the Admin UI or your PKI.
            from api.sdpctl_trust import certificate_details, read_pem_file

            details = certificate_details(read_pem_file(source))
            print("      " + details.replace("\n", "\n      ").rstrip())
        except (ValueError, ImportError) as exc:
            print(f"      Could not read the certificate details: {exc}", file=sys.stderr)
        try:
            dest = install_ca_file(fqdn, source)
        except (CaPinError, FilePermError, OSError) as exc:
            print_error("E06", f"CA file not installed: {exc}", "Export the Controller CA certificate (not a leaf or a key).")
            return
        print(f"      Installed {dest}.")

