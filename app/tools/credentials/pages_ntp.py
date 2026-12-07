"""Menu C's NTP servers level: list, add, edit and delete, each row checked with the tools' rules."""
import sys
from core.typeahead import getpass  # clears typed-ahead keys before the hidden prompt
from typing import Any, Dict, Optional

from config import NTP_SHA384_MIN_PEER
from core.color import bad
from core.utils import clean_for_terminal, cnsa_strict, prompt_yes
from core.checks import is_valid_host
from core.ntp_model import canonical_ntp_key_type, ntp_key_error
from core.overrides import GLOBAL_ROW_TEXT, is_marker
from core.screen import page
from tools.credentials.ask import _ask, _cancellable, _pick
from tools.credentials.rules import NTP_KEY_CHOICES, _has_control, _lab, field_hint


class NtpPages:
    """Mixed into CredentialsEditor (tools/credentials_editor.py), which provides doc, nav and the shared display helpers."""

    @staticmethod
    def _ntp_line(row: Any) -> str:
        """One server for the list: hostname, key type and number; the key only as set/none."""
        if is_marker(row):
            # Only on a Global page: the tools refuse the file while it is there.
            return GLOBAL_ROW_TEXT
        if isinstance(row, str):
            return clean_for_terminal(row)
        if not isinstance(row, dict):
            return "(not a server row; delete it)"
        host = clean_for_terminal(str(row.get("hostname") or "(no hostname)"))
        kt = str(row.get("keyType") or "")
        if not kt:
            return f"{host}  no key"
        return f"{host}  {canonical_ntp_key_type(kt)} key {row.get('keyNo') or '?'}  key {'set' if row.get('key') else 'missing'}"

    def ntp_page(self, bucket: Dict[str, Any], title: str, *, collective: bool = False) -> None:
        """List, add, edit and delete NTP servers for one bucket; on a collective, G adds or removes the global list."""
        while True:
            # off: index of the first own row (the "global" entry, if any, is first).
            rows, off = self._own_rows(bucket, "ntp_servers", collective)
            own = rows[off:]
            page(f"creds:{title}:ntp")
            print(f"\n  {title} > NTP servers")
            if collective:
                print(self._global_status(bool(off), len(own)))
            if not own:
                print("      (none)")
            for n, row in enumerate(own, 1):
                print(f"  {n:>2}) {self._ntp_line(row)}")
            print("   A) Add   E) Edit   D) Delete   " + ("G) Global on/off   " if collective else "") + "B) Back")
            print(self.NAV_LINE)
            keys = ["a", "e", "d", "b", "v", "s", "q"] + (list(self.GLOBAL_KEYS) if collective else [])
            choice = _pick(f"Select A, E, D, {'G, ' if collective else ''}B, V, S or Q: ", keys)
            if choice == "b":
                return
            if self.nav(choice):
                continue
            if choice in self.GLOBAL_KEYS:
                self._toggle_global(bucket, "ntp_servers")
                continue
            if choice == "a":
                row = _cancellable(self._ntp_form, {})
                if row:
                    rows.append(row)
                continue
            if not own:
                print("      No servers yet.", file=sys.stderr)
                continue
            n = self._row_number(len(own))
            if n is None:
                continue
            if choice == "d":
                if prompt_yes(f"      Delete {self._ntp_line(own[n - 1])}? [y/N]: "):
                    rows.pop(off + n - 1)
                continue
            old = own[n - 1]
            start = old if isinstance(old, dict) else {"hostname": old} if isinstance(old, str) else {}
            row = _cancellable(self._ntp_form, start)
            if row:
                rows[off + n - 1] = row

    def _ntp_form(self, start: Dict[str, Any]) -> Optional[Dict[str, str]]:
        """Ask hostname, keyType (pick), keyNo and key; Enter keeps each current part. None when cancelled or refused.

        The finished row goes through ntp_key_error, the rule the load and the
        PUT use, so the file can never hold a row menu 5 would refuse.
        """
        from core.ntp_model import NTP_KEY_NO_MAX, ntp_key_no_ok

        cur_host = str(start.get("hostname") or "")
        cur_type = canonical_ntp_key_type(start.get("keyType")) if start.get("keyType") else ""
        cur_no = str(start.get("keyNo") or "")
        cur_key = str(start.get("key") or "")
        while True:
            host = _ask(f"      Hostname or IP [{cur_host or 'Enter cancels'}]: ") or cur_host
            if not host:
                # Enter on an empty required field cancels the form (Ctrl+C does
                # too, through _cancellable, and stays on this page).
                print("      Not added.")
                return None
            if is_marker(host):
                # "global" is the list-level entry, not a server; G on the list adds it.
                print("      \"global\" is not a server name. Use G on the NTP list to include the global servers.",
                      file=sys.stderr)
                continue
            if not _has_control(host) and is_valid_host(host):
                break
            print("      Enter an IP address or FQDN (for example ntp.example.com).", file=sys.stderr)
        print(f"      {field_hint('keyType')}")
        options = list(NTP_KEY_CHOICES) + ["none"]
        for i, name in enumerate(options, 1):
            print(f"        {i}) {name}")
        keep_label = cur_type or "none"
        # Only Enter keeps the current type. Any other answer that is not a menu
        # number asks again: it used to keep the current type, which on a new
        # server is "none", so typing the type's name saved a server with no key.
        while True:
            raw = _ask(f"      Key type 1-{len(options)} [Enter keeps {keep_label}]: ")
            if not raw:
                key_type = cur_type
                break
            if raw.isdigit() and 1 <= int(raw) <= len(options):
                key_type = "" if options[int(raw) - 1] == "none" else options[int(raw) - 1]
                break
            print(f"      Enter a number from 1 to {len(options)}, or Enter to keep {keep_label}.", file=sys.stderr)
        key_no, key = "", ""
        if key_type:
            if key_type == "SHA256" and cnsa_strict() and not _lab():
                print("      WARNING: SHA256 is below CNSA 2.0; SHA384 or SHA512 is preferred.", file=sys.stderr)
            if key_type == "SHA384":
                print(f"      Note: SHA384 needs a v{NTP_SHA384_MIN_PEER} Controller; test login checks it.")
            while True:
                key_no = _ask(f"      Key number 1-{NTP_KEY_NO_MAX} [{cur_no or 'Enter cancels'}]: ") or cur_no
                if not key_no:
                    print("      Not saved.")
                    return None
                if ntp_key_no_ok(key_no):
                    key_no = str(int(key_no))
                    break
                print(f"      Key number must be a whole number from 1 to {NTP_KEY_NO_MAX}.", file=sys.stderr)
            while True:
                first = getpass(f"      Key{' (Enter keeps the current key)' if cur_key else ''}: ").strip()
                if not first and cur_key:
                    key = cur_key
                    break
                if not first:
                    # A key type needs a key; Enter with nothing typed cancels the form.
                    print("      A key type needs a key. Not saved.")
                    return None
                if first == getpass("      Key again: ").strip():
                    key = first
                    break
                print(bad("      The two entries did not match. Try again.", stream=sys.stderr), file=sys.stderr)
        problem = ntp_key_error(host, key_type, key_no, key)
        if problem:
            print(f"      {problem}. Server not saved.", file=sys.stderr)
            return None
        row: Dict[str, str] = {"hostname": host}
        if key_type:
            row.update(keyType=key_type, keyNo=key_no, key=key)
        return row

