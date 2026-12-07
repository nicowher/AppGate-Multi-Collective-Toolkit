"""Menu C's SNMP levels: users (each with its own passphrases, access, algorithms and view), system info, extra lines."""
import sys
from typing import Any, Dict, List, Optional, Tuple

import config  # read at call time so LAB_MODE / CNSA_STRICT are current
from core.color import bad, caution, dim
from core.overrides import GLOBAL_ROW_TEXT, is_marker, split_global
from core.snmp_model import redact_line
from core.utils import clean_for_terminal, prompt_yes
from core.screen import page
from tools.credentials.ask import _ask, _cancellable, _pick, ask_secret, ask_value
from tools.credentials.rules import _lab, field_error, field_hint


class SnmpPages:
    """Mixed into CredentialsEditor (tools/credentials_editor.py), which provides doc, nav and the shared display helpers."""

    @staticmethod
    def _snmp_count(value: Any) -> int:
        """Own rows in an SNMP list (the "global" entry is not a row), or set values in snmp_system, for the page notes."""
        if isinstance(value, list):
            return len(split_global(value)[1])
        if isinstance(value, dict):
            return sum(1 for v in value.values() if isinstance(v, str) and v.strip())
        return 0

    @staticmethod
    def _snmp_user_line(row: Any) -> str:
        """One user for the list: name, access, level, algorithms, OID count; passphrases only set/missing; a view without the system group flagged."""
        from core.snmp_model import SYSTEM_OID, canonical_auth, canonical_priv, oid_covers

        if is_marker(row):
            # Only on a Global page: the tools refuse the file while it is there.
            return GLOBAL_ROW_TEXT
        if not isinstance(row, dict):
            return "(not a user row; delete it)"
        name = clean_for_terminal(str(row.get("name") or "(no name)"))
        oids = [str(o).lstrip(".") for o in row.get("oids") or [] if isinstance(o, (str, int))]
        auth = canonical_auth(row.get("auth_protocol")) or f"{canonical_auth(config.SNMP_AUTH_PROTOCOL)} (default)"
        priv = canonical_priv(row.get("priv_protocol")) or f"{canonical_priv(config.SNMP_PRIV_PROTOCOL)} (default)"
        secrets = "set" if row.get("auth") and row.get("priv") else "missing"
        view = f"{len(oids)} OID(s)" if oids else "no view (reads every MIB)"
        warn = "  " + caution("no system group") if oids and not any(oid_covers(o, SYSTEM_OID) for o in oids) else ""
        return (f"{name:<16} {row.get('access') or 'ro'} {row.get('level') or 'priv':<6} {auth}/{priv}  "
                f"passphrases {secrets}  {view}{warn}")

    def snmp_users_page(self, bucket: Dict[str, Any], title: str, *, collective: bool = False) -> None:
        """List, add, edit and delete SNMP users for one bucket.

        A collective's list replaces the global one, unless G adds the "global"
        entry: then the boxes get every global user plus these, and a user
        here with a global user's name replaces that one.
        """
        while True:
            # off: index of the first own row (the "global" entry, if any, is first).
            rows, off = self._own_rows(bucket, "snmp_users", collective)
            own = rows[off:]
            page(f"creds:{title}:snmp-users")
            print(f"\n  {title} > SNMP users")
            if collective:
                print(self._global_status(bool(off), len(own)))
            if not own:
                print("      (none)")
            for n, row in enumerate(own, 1):
                print(f"  {n:>2}) {self._snmp_user_line(row)}")
            print("   A) Add   E) Edit   D) Delete   " + ("G) Global on/off   " if collective else "") + "B) Back")
            print(self.NAV_LINE)
            keys = ["a", "e", "d", "b", "v", "s", "q"] + (list(self.GLOBAL_KEYS) if collective else [])
            choice = _pick(f"Select A, E, D, {'G, ' if collective else ''}B, V, S or Q: ", keys)
            if choice == "b":
                if not rows:
                    bucket.pop("snmp_users", None)
                return
            if self.nav(choice):
                continue
            if choice in self.GLOBAL_KEYS:
                self._toggle_global(bucket, "snmp_users")
                continue
            if choice == "a":
                # Names must be unique within this list only: the same name as a
                # global user is how a collective replaces that user.
                taken = {str(r.get("name") or "").lower() for r in own if isinstance(r, dict)}
                row = _cancellable(lambda start: self._snmp_user_form(start, taken), {})
                if row:
                    rows.append(row)
                continue
            if not own:
                print("      No users yet.", file=sys.stderr)
                continue
            n = self._row_number(len(own))
            if n is None:
                continue
            if choice == "d":
                # The invalid "global" row (Global page only) is named in full, not as a user called "global".
                label = GLOBAL_ROW_TEXT if is_marker(own[n - 1]) else                     f"SNMP user {self._snmp_user_line(own[n - 1]).split()[0]}"
                if prompt_yes(f"      Delete {label}? [y/N]: "):
                    rows.pop(off + n - 1)
                continue
            old = own[n - 1] if isinstance(own[n - 1], dict) else {}
            taken = {str(r.get("name") or "").lower() for i, r in enumerate(own, 1) if isinstance(r, dict) and i != n}
            row = _cancellable(lambda start: self._snmp_user_form(start, taken), dict(old))
            if row:
                rows[off + n - 1] = row

    @staticmethod
    def _choose(label: str, options: Tuple[str, ...], current: str, note: str = "") -> str:
        """Pick one option by number; Enter keeps current. The options are fixed words, so no free text reaches the file."""
        print(f"      {label}{(' (' + note + ')') if note else ''}:")
        for i, opt in enumerate(options, 1):
            print(f"        {i}) {opt}")
        while True:
            raw = _ask(f"      {label} 1-{len(options)} [Enter keeps {current}]: ")
            if not raw:
                return current
            if raw.isdigit() and 1 <= int(raw) <= len(options):
                return options[int(raw) - 1]
            print("      Choose one of the numbers.", file=sys.stderr)

    def _snmp_user_form(self, start: Dict[str, Any], taken: set) -> Optional[Dict[str, Any]]:
        """Ask one SNMP user field by field, each checked as it is typed; the finished row passes the tools' own check.

        Name (unique), passphrases (hidden, twice; Enter keeps), access, level,
        algorithms (Enter keeps; empty means config.py's default) and the OIDs
        of the user's view. rw and lower levels, and MD5 / SHA-1 / DES, are
        offered only with LAB_MODE on. None when cancelled.
        """
        from core.snmp_model import (
            AUTH_PROTOCOLS, PRIV_PROTOCOLS, SYSTEM_OID, normalize_oid, oid_covers, protocol_errors, user_errors,
        )

        lab = _lab()
        row: Dict[str, Any] = dict(start)
        print(f"      {field_hint('snmp_name')}")
        while True:
            name = _ask(f"      User name [{row.get('name') or 'Enter cancels'}]: ") or str(row.get("name") or "")
            if not name:
                print("      Not added.")
                return None
            problem = field_error("snmp_name", name, row, self.doc)
            if not problem and name.lower() in taken:
                problem = "another user in this list has that name"
            if not problem:
                row["name"] = name
                break
            print(bad(f"      User name: {problem}. Try again.", stream=sys.stderr), file=sys.stderr)
        print(f"      {field_hint('auth')}")
        for key, label in (("auth", "Auth passphrase"), ("priv", "Priv passphrase")):
            while True:
                value = ask_secret(label)
                if value in ("", None):
                    if row.get(key):
                        break
                    print(bad(f"      {label} is required.", stream=sys.stderr), file=sys.stderr)
                    continue
                problem = field_error(key, value, row, self.doc)
                if not problem:
                    row[key] = value
                    break
                print(bad(f"      {label}: {problem}. Try again.", stream=sys.stderr), file=sys.stderr)
        access_opts = ("ro", "rw") if lab else ("ro",)
        level_opts = ("priv", "auth", "noauth") if lab else ("priv",)
        row["access"] = self._choose("Access", access_opts, str(row.get("access") or "ro"),
                                     "rw only with LAB_MODE on" if not lab else "rw allowed: LAB_MODE")
        row["level"] = self._choose("Minimum level", level_opts, str(row.get("level") or "priv"),
                                    "authPriv only with LAB_MODE off" if not lab else "lower levels allowed: LAB_MODE")
        auth_opts = tuple(k for k, v in AUTH_PROTOCOLS.items() if lab or not v["weak"]) + ("default",)
        priv_opts = tuple(k for k, v in PRIV_PROTOCOLS.items() if lab or not v["weak"]) + ("default",)
        while True:
            auth = self._choose("Auth algorithm", auth_opts, str(row.get("auth_protocol") or "default"),
                                f"default is {config.SNMP_AUTH_PROTOCOL}")
            priv = self._choose("Priv algorithm", priv_opts, str(row.get("priv_protocol") or "default"),
                                f"default is {config.SNMP_PRIV_PROTOCOL}")
            problems = protocol_errors("" if auth == "default" else auth, "" if priv == "default" else priv, lab=lab)
            if not problems:
                break
            print(bad(f"      {'; '.join(problems)}. Choose again.", stream=sys.stderr), file=sys.stderr)
        for key, value in (("auth_protocol", auth), ("priv_protocol", priv)):
            if value == "default":
                row.pop(key, None)
            else:
                row[key] = value
        current = [str(o) for o in row.get("oids") or []]
        print("      View: numeric OIDs this user may read, comma separated (for example 1.3.6.1.2.1.1, 1.3.6.1.2.1.25).")
        while True:
            raw = _ask(f"      OIDs [{', '.join(current) or 'none: reads every MIB'}] (Enter keeps, '-' for none): ")
            if not raw:
                oids = current
            elif raw == "-":
                oids = []
            else:
                try:
                    oids = []
                    for part in raw.split(","):
                        if part.strip():
                            norm = normalize_oid(part)
                            if norm not in oids:
                                oids.append(norm)
                except ValueError as exc:
                    print(bad(f"      {exc}. Try again.", stream=sys.stderr), file=sys.stderr)
                    continue
            break
        if oids:
            row["oids"] = oids
            if not any(oid_covers(o, SYSTEM_OID) for o in oids):
                print(caution(f"      WARNING: this view leaves out the system group ({SYSTEM_OID}): sysName and "
                              "sysUpTime are not readable as this user, and its walk reads the first OID instead.",
                              stream=sys.stderr), file=sys.stderr)
        else:
            row.pop("oids", None)
        problems = user_errors(row, lab=lab)
        if problems:
            # Belt and braces: every field was checked above, so this means a value
            # from the file that the form kept (Enter) no longer passes.
            print(bad(f"      Not saved: {'; '.join(problems)}.", stream=sys.stderr), file=sys.stderr)
            return None
        return row

    def snmp_system_page(self, bucket: Dict[str, Any], title: str) -> None:
        """sysLocation / sysContact / sysName / sysDescr templates. A collective that sets any of them uses only its own."""
        from core.snmp_model import PLACEHOLDERS, SYSTEM_KEYS, system_value_error

        while True:
            values = bucket.get("snmp_system") if isinstance(bucket.get("snmp_system"), dict) else {}
            page(f"creds:{title}:snmp-system")
            print(f"\n  {title} > SNMP system info")
            print(f"      Placeholders filled per box: {', '.join('{' + p + '}' for p in PLACEHOLDERS)}")
            for n, key in enumerate(SYSTEM_KEYS, 1):
                shown = clean_for_terminal(str(values.get(key) or "")) or dim("not set")
                print(f"  {n:>2}) {key:<12} {shown}")
            print("   B) Back")
            print(self.NAV_LINE)
            choice = _ask("Select a number, B, V, S or Q: ").lower()
            if choice == "b":
                if not values:
                    bucket.pop("snmp_system", None)
                return
            if self.nav(choice):
                continue
            if not choice.isdigit() or not 1 <= int(choice) <= len(SYSTEM_KEYS):
                print("      Invalid choice.", file=sys.stderr)
                continue
            key = SYSTEM_KEYS[int(choice) - 1]
            while True:
                value = ask_value(key)
                if value == "":
                    break
                if value is None:
                    values.pop(key, None)
                    bucket["snmp_system"] = values
                    print(f"      {key}: cleared.")
                    break
                problem = system_value_error(key, value)
                if problem:
                    print(bad(f"      {problem}. Try again.", stream=sys.stderr), file=sys.stderr)
                    continue
                values[key] = value
                bucket["snmp_system"] = values
                break

    def snmp_extra_page(self, bucket: Dict[str, Any], title: str, *, collective: bool = False) -> None:
        """Other snmpd.conf lines, one directive each, checked against the block list as they are typed.

        On a collective, G adds or removes the "global" entry: the global lines
        plus these (the same line is not written twice).
        """
        from core.snmp_model import extra_line_error

        while True:
            # off: index of the first own row (the "global" entry, if any, is first).
            rows, off = self._own_rows(bucket, "snmp_extra_lines", collective)
            own = rows[off:]
            page(f"creds:{title}:snmp-extra")
            print(f"\n  {title} > SNMP extra lines")
            if collective:
                print(self._global_status(bool(off), len(own)))
            if not own:
                print("      (none)")
            for n, line in enumerate(own, 1):
                # Community strings hidden, as in the backup (the edit form still shows the value).
                print(f"  {n:>2}) {GLOBAL_ROW_TEXT if is_marker(line) else clean_for_terminal(redact_line(str(line)))[:90]}")
            print("   A) Add   E) Edit   D) Delete   " + ("G) Global on/off   " if collective else "") + "B) Back")
            print(self.NAV_LINE)
            keys = ["a", "e", "d", "b", "v", "s", "q"] + (list(self.GLOBAL_KEYS) if collective else [])
            choice = _pick(f"Select A, E, D, {'G, ' if collective else ''}B, V, S or Q: ", keys)
            if choice == "b":
                if not rows:
                    bucket.pop("snmp_extra_lines", None)
                return
            if self.nav(choice):
                continue
            if choice in self.GLOBAL_KEYS:
                self._toggle_global(bucket, "snmp_extra_lines")
                continue
            if choice in ("e", "d"):
                if not own:
                    print("      No lines yet.", file=sys.stderr)
                    continue
                n = self._row_number(len(own))
                if n is None:
                    continue
                if choice == "d":
                    # The invalid "global" row (Global page only) shows its note, not a bare "global".
                    label = GLOBAL_ROW_TEXT if is_marker(own[n - 1]) else clean_for_terminal(str(own[n - 1]))[:60]
                    if prompt_yes(f"      Delete {label}? [y/N]: "):
                        rows.pop(off + n - 1)
                    continue
            else:
                n = None
            while True:
                line = _ask("      snmpd.conf line [Enter cancels]: ")
                if not line:
                    print("      Not changed.")
                    break
                if is_marker(line):
                    # "global" is the list-level entry, not a directive; G on the list adds it.
                    print("      \"global\" is not an snmpd.conf line. Use G on the list to include the global lines.",
                          file=sys.stderr)
                    continue
                problem = extra_line_error(line)
                if problem:
                    print(bad(f"      {problem}. Try again.", stream=sys.stderr), file=sys.stderr)
                    continue
                if n is None:
                    rows.append(line.strip())
                else:
                    rows[off + n - 1] = line.strip()
                break

    def snmp_warnings(self) -> List[str]:
        """Users whose view leaves out the system group, across Global and every collective (shown with the review)."""
        from core.snmp_model import SYSTEM_OID, oid_covers

        out = []
        buckets = [("Global", self.doc)] + [(f"collective {i}", c) for i, c in self._rows()]
        for where, bucket in buckets:
            for row in bucket.get("snmp_users") or [] if isinstance(bucket.get("snmp_users"), list) else []:
                if not isinstance(row, dict):
                    continue
                oids = [str(o).lstrip(".") for o in row.get("oids") or [] if isinstance(o, (str, int))]
                if oids and not any(oid_covers(o, SYSTEM_OID) for o in oids):
                    out.append(f"{where}: SNMP user {clean_for_terminal(str(row.get('name')))} has a view without "
                               f"the system group ({SYSTEM_OID})")
        return out

