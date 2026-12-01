"""Menu C's collectives: the table, add, one collective's page, what the tools will use, and the CA import."""
import os
import sys
from typing import Any, Dict, List, Optional, Tuple

from core.color import dim
from core.fileperm import FilePermError
from core.utils import clean_for_terminal, print_error
from tools.credentials.ask import _ask, _pick
from tools.credentials.rules import (
    CLEAR_WORD,
    DELETE_WORD,
    FIELDS,
    FIELD_KEYS,
    SNMP_LEVELS,
    field_error,
    field_hint,
)


class CollectivePages:
    """Mixed into CredentialsEditor (tools/credentials_editor.py), which provides doc, nav and the shared display helpers."""

    def collectives_page(self) -> None:
        """1) View configured, 2) Add, B) Back."""
        while True:
            count = len(self._rows())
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
        if isinstance(col.get("ntp_servers"), list) and col["ntp_servers"]:
            names.append("ntp_servers")
        if self._allow_count(col.get("allowed_sources")):
            names.append("allowed_sources")
        names += [key for key, _label, _unit in SNMP_LEVELS if self._snmp_count(col.get(key))]
        return ", ".join(names) or "none (all global)"

    def view_collectives(self) -> None:
        """Table of number, FQDN, IP and overrides. A number opens that collective; T tests every one."""
        while True:
            rows = self._rows()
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
        """FQDN prompt with the host check and the duplicate check. Enter keeps current; with no current value it returns "" (cancel)."""
        print(f"      {field_hint('fqdn')}")
        while True:
            value = _ask(f"      Controller FQDN [{current or 'Enter cancels'}]: ") or current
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
        """Controller IP prompt. Enter keeps; 'clear' removes it."""
        print(f"      {field_hint('agip')}")
        while True:
            raw = _ask(f"      Controller IP [{current or 'none'}] (Enter keeps, '{CLEAR_WORD}' empties): ")
            if not raw:
                return current
            if raw.lower() == CLEAR_WORD:
                return ""
            problem = field_error("agip", raw, {}, self.doc)
            if not problem:
                return raw
            print(f"      Controller IP: {problem}.", file=sys.stderr)

    def add_collective(self) -> None:
        """New collective: FQDN (required, unique) and IP. Everything else inherits Global until set."""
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

    def collective_page(self, number: int, col: Dict[str, Any]) -> None:
        """One collective: FQDN, IP, overrides, test login, CA file, delete."""
        while True:
            fqdn = clean_for_terminal(str(col.get("fqdn") or ""))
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
                typed = _ask(f"      Type {DELETE_WORD} to remove collective {number} ({fqdn}): ")
                if typed == DELETE_WORD:
                    self.collectives().remove(col)
                    print(f"      Collective {number} removed (saved only when you save).")
                    return
                print("      Not deleted.")

    def show_effective(self, number: int, col: Dict[str, Any]) -> None:
        """Read-only: every value a tool will use for this collective, and whether it is the collective's own or inherited from Global.

        The same rules the tools apply (a field: own value else Global; a list
        or map: the collective's own when it sets one, else Global's), so the
        operator does not have to work out inheritance from two pages.
        Secrets show only set / empty. Includes unsaved edits.
        """
        def source(key: str) -> str:
            own = col.get(key)
            return "own" if own not in (None, "", [], {}) else "global"

        def pick(key: str, empty: Any) -> Any:
            return col.get(key) if source(key) == "own" else self.doc.get(key, empty)

        print(f"\n  Collective {number} ({clean_for_terminal(str(col.get('fqdn') or ''))}): what the tools will use")
        for key, label, secret in FIELDS:
            bucket = col if source(key) == "own" else self.doc
            print(f"   {label:<30} {self._display(bucket, key, secret)}  {dim(source(key))}")
        ntp = pick("ntp_servers", [])
        rows = ntp if isinstance(ntp, list) else []
        print(f"   {'NTP servers':<30} {len(rows)} server(s)  {dim(source('ntp_servers'))}")
        for row in rows:
            print(f"      {self._ntp_line(row)}")
        allow = pick("allowed_sources", {})
        print(f"   {'Allowed sources':<30} {self._allow_count(allow)} row(s)  {dim(source('allowed_sources'))}")
        for kind, block in (allow.items() if isinstance(allow, dict) else []):
            for slot, slot_rows in (block.items() if isinstance(block, dict) else []):
                if isinstance(slot_rows, list) and slot_rows:
                    shown = ", ".join(self._allow_line(r) for r in slot_rows)
                    print(f"      {clean_for_terminal(str(kind))} > {clean_for_terminal(str(slot))}: {shown}")
        users = pick("snmp_users", [])
        users = users if isinstance(users, list) else []
        print(f"   {'SNMP users':<30} {len(users)} user(s)  {dim(source('snmp_users'))}")
        for row in users:
            print(f"      {self._snmp_user_line(row)}")
        system = pick("snmp_system", {})
        system = system if isinstance(system, dict) else {}
        print(f"   {'SNMP system info':<30} {self._snmp_count(system)} value(s)  {dim(source('snmp_system'))}")
        for key, value in system.items():
            if isinstance(value, str) and value.strip():
                print(f"      {clean_for_terminal(str(key))} {clean_for_terminal(value)[:80]}")
        extra = pick("snmp_extra_lines", [])
        extra = extra if isinstance(extra, list) else []
        print(f"   {'SNMP extra lines':<30} {len(extra)} line(s)  {dim(source('snmp_extra_lines'))}")
        for line in extra:
            print(f"      {clean_for_terminal(str(line))[:90]}")
        _ask("      Enter to go back: ")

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
            dest = install_ca_file(fqdn, source)
        except (CaPinError, FilePermError, OSError) as exc:
            print_error("E06", f"CA file not installed: {exc}", "Export the Controller CA certificate (not a leaf or a key).")
            return
        print(f"      Installed {dest}.")

