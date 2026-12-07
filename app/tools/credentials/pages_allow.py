"""Menu C's allowed-sources levels: appliance type, slot, then rows checked as they are typed."""
import sys
from typing import Any, Dict, Optional

from config import ALLOW_SOURCES_SLOT_PARENT
from core.color import bad
from core.utils import clean_for_terminal, prompt_yes
from core.checks import normalize_allow_source
from core.overrides import GLOBAL_ROW_TEXT, has_global_slot, is_marker, marker_count, split_global
from core.screen import page
from tools.credentials.ask import _ask, _cancellable, _pick
from tools.credentials.rules import ALLOW_TYPES, _has_control, allow_slots


class AllowPages:
    """Mixed into CredentialsEditor (tools/credentials_editor.py), which provides doc, nav and the shared display helpers."""

    @staticmethod
    def _allow_count(src: Any) -> int:
        """Total own rows in an allowed_sources map (all types and slots); the "global" entry is not a row."""
        if not isinstance(src, dict):
            return 0
        total = 0
        for block in src.values():
            if isinstance(block, dict):
                total += sum(len(split_global(rows)[1]) for rows in block.values() if isinstance(rows, list))
        return total

    @staticmethod
    def _type_note(block: Any, count: int, collective: bool) -> str:
        """One type's line on the types page, saying what its slots page says.

        A collective type with a "global" slot shows "global + N" (the rows
        alone read as replacing global). On Global a "global" entry is an
        invalid row, counted and marked so the problem is visible from here.
        """
        markers = marker_count(block) if isinstance(block, dict) else 0
        if collective:
            return f"global + {count} row(s)" if markers else f"{count} row(s)"
        if markers:
            return f'{count + markers} row(s), {markers} invalid ("global")'
        return f"{count} row(s)"

    @staticmethod
    def _type_key(src: Dict[str, Any], kind: str) -> str:
        """The key already used in the file for this type (any case), else the canonical name."""
        for key in src:
            if str(key).replace(" ", "").lower() == kind.lower():
                return key
        return kind

    def allow_types_page(self, bucket: Dict[str, Any], title: str, *, collective: bool = False) -> None:
        """Level 1: appliance type ("all" applies to every box)."""
        while True:
            src = bucket.get("allowed_sources")
            if not isinstance(src, dict):
                src = {}
                bucket["allowed_sources"] = src
            page(f"creds:{title}:allow")
            print(f"\n  {title} > Allowed sources")
            if collective:
                # The rule in core/overrides.py, said once where the operator starts.
                if has_global_slot(src):
                    print("      Global entries: included in at least one slot. Slots with no rows here keep the global rows;")
                    print("      a slot with rows and no global entry replaces only that slot.")
                elif self._allow_count(src):
                    print("      Global entries: not included. These rows replace the whole global map (G on a slot's list adds global).")
                else:
                    print("      No rows here, so the global map is used (G on a slot's list adds global to that slot).")
            for n, kind in enumerate(ALLOW_TYPES, 1):
                block = src.get(self._type_key(src, kind))
                count = self._allow_count({kind: block}) if isinstance(block, dict) else 0
                print(f"  {n:>2}) {kind:<20} {self._type_note(block, count, collective)}")
            print("   B) Back")
            print(self.NAV_LINE)
            choice = _ask("Select a number, B, V, S or Q: ").lower()
            if choice == "b":
                return
            if self.nav(choice):
                continue
            if not choice.isdigit() or not 1 <= int(choice) <= len(ALLOW_TYPES):
                print("      Invalid choice.", file=sys.stderr)
                continue
            kind = ALLOW_TYPES[int(choice) - 1]
            self.allow_slots_page(src, kind, title, collective=collective)

    def allow_slots_page(self, src: Dict[str, Any], kind: str, title: str, *, collective: bool = False) -> None:
        """Level 2: the slots that exist for this type (SSH, SPA, Admin, HTTPS, Ping, SNMP)."""
        standard = allow_slots(kind)
        while True:
            key = self._type_key(src, kind)
            block = src.get(key) if isinstance(src.get(key), dict) else {}
            # A slot already in the file with rows is listed even when it is not a
            # GUI slot for this type: menu 6 still applies it (or ignores an
            # unknown name), so it must be visible here to be reviewed or deleted.
            extra = [s for s, rows in block.items()
                     if s not in standard and isinstance(rows, list) and rows]
            slots = list(standard) + extra
            page(f"creds:{title}:allow:{kind}")
            print(f"\n  {title} > Allowed sources > {kind}")
            for n, slot in enumerate(slots, 1):
                rows = block.get(slot)
                note = ""
                if slot in extra:
                    note = ("  (not a standard slot for this type)" if slot in ALLOW_SOURCES_SLOT_PARENT
                            else "  (unknown slot; menu 6 ignores it)")
                include, own = split_global(rows)
                if collective:
                    plus, count = ("global + " if include else ""), len(own)
                else:
                    # Global: "global" is an (invalid) row here, counted like one and marked.
                    plus, count = "", len(rows) if isinstance(rows, list) else 0
                    bad_rows = marker_count(rows)
                    if bad_rows:
                        note = f', {bad_rows} invalid ("global"){note}'
                print(f"  {n:>2}) {clean_for_terminal(str(slot)):<8} {plus}{count} row(s){note}")
            print("   B) Back")
            print(self.NAV_LINE)
            choice = _ask("Select a number, B, V, S or Q: ").lower()
            if choice == "b":
                return
            if self.nav(choice):
                continue
            if not choice.isdigit() or not 1 <= int(choice) <= len(slots):
                print("      Invalid choice.", file=sys.stderr)
                continue
            self.allow_rows_page(src, kind, slots[int(choice) - 1], title, collective=collective)

    def allow_rows_page(self, src: Dict[str, Any], kind: str, slot: str, title: str, *, collective: bool = False) -> None:
        """Level 3: rows of address / netmask / NIC. Each row passes the same check menu 6 uses before a PUT.

        On a collective, G adds or removes the "global" entry for this slot only.
        """
        while True:
            key = self._type_key(src, kind)
            block = src.get(key)
            if isinstance(block, dict) and isinstance(block.get(slot), list):
                # off: index of the first own row (the "global" entry, if any, is first).
                rows, off = self._own_rows(block, slot, collective)
            else:
                rows, off = [], 0
            own = rows[off:]
            page(f"creds:{title}:allow:{kind}:{slot}")
            print(f"\n  {title} > Allowed sources > {kind} > {slot}")
            if collective:
                print(self._global_status(bool(off), len(own)))
            if not own:
                print("      (none)")
            for n, row in enumerate(own, 1):
                print(f"  {n:>2}) {self._allow_line(row)}")
            print("   A) Add   E) Edit   D) Delete   " + ("G) Global on/off   " if collective else "") + "B) Back")
            print(self.NAV_LINE)
            keys = ["a", "e", "d", "b", "v", "s", "q"] + (list(self.GLOBAL_KEYS) if collective else [])
            choice = _pick(f"Select A, E, D, {'G, ' if collective else ''}B, V, S or Q: ", keys)
            if choice == "b":
                return
            if self.nav(choice):
                continue
            if choice in self.GLOBAL_KEYS:
                # Type and slot are created here too, so "global" alone can be stored.
                if not isinstance(src.get(key), dict):
                    src[key] = {}
                self._toggle_global(src[key], slot)
                continue
            if choice == "a":
                row = _cancellable(self._allow_form, {})
                if row:
                    # Type and slot are created only when the first row is added.
                    if not isinstance(src.get(key), dict):
                        src[key] = {}
                    if not isinstance(src[key].get(slot), list):
                        src[key][slot] = []
                    src[key][slot].append(row)
                continue
            if not own:
                print("      No rows yet.", file=sys.stderr)
                continue
            n = self._row_number(len(own))
            if n is None:
                continue
            if choice == "d":
                if prompt_yes(f"      Delete {self._allow_line(own[n - 1])}? [y/N]: "):
                    rows.pop(off + n - 1)
                    # The last row out takes its empty slot and type with it, so
                    # the file does not keep a map that has no rows (the tools
                    # read such a map as inherit too, but it is tidier and the
                    # review shows the collective back on the global map).
                    if not rows:
                        block.pop(slot, None)
                        if not block:
                            src.pop(key, None)
                continue
            row = _cancellable(self._allow_form, own[n - 1] if isinstance(own[n - 1], dict) else {})
            if row:
                rows[off + n - 1] = row

    @staticmethod
    def _allow_line(row: Any) -> str:
        """address/netmask on NIC (or Any); a row the tools would refuse says so."""
        if is_marker(row):
            # Only on a Global page: the tools refuse the file while it is there.
            return GLOBAL_ROW_TEXT
        try:
            good = normalize_allow_source(row)
        except ValueError as exc:
            return f"(invalid: {exc}; edit or delete it)"
        return f"{good['address']}/{good['netmask']} on {good.get('nic') or 'Any'}"

    @staticmethod
    def _allow_form(start: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Ask address, netmask and NIC (Enter = Any). The row is normalized exactly as menu 6 will send it.

        Each field is checked as it is typed, so a bad entry is refused at the
        prompt that took it, with its own message. Before, a control character
        was taken as an address and the operator went through all three fields
        to be told only that the netmask was wrong.
        """
        import ipaddress

        cur_addr = str(start.get("address") or "")
        cur_mask = str(start.get("netmask") if start.get("netmask") is not None else "")
        cur_nic = str(start.get("nic") or "")
        print("      Address: IPv4 or IPv6 network (example 192.0.2.0). Netmask: prefix length (example 24).")
        while True:
            addr = _ask(f"      Address [{cur_addr or 'Enter cancels'}]: ") or cur_addr
            if not addr:
                print("      Not added.")
                return None
            try:
                if _has_control(addr):
                    raise ValueError
                ipaddress.ip_address(addr.split("%", 1)[0])
                break
            except ValueError:
                # print("DEBUG editor: allow address refused")
                print(bad("      Not an IP address (for example 192.0.2.0 or 2001:db8::). Try again "
                          "(Enter on an empty address cancels).", stream=sys.stderr), file=sys.stderr)
        while True:
            mask = _ask(f"      Netmask [{cur_mask or 'Enter cancels'}]: ") or cur_mask
            if not mask:
                print("      Not added.")
                return None
            try:
                # The shared rule menu 6 uses: whole number, in range for the
                # address family, 0 only on 0.0.0.0 or ::.
                normalize_allow_source({"address": addr, "netmask": mask})
                break
            except ValueError as exc:
                print(bad(f"      {exc}. Try again (Enter on an empty netmask cancels).", stream=sys.stderr), file=sys.stderr)
        while True:
            nic = _ask(f"      NIC (Enter = {cur_nic or 'Any'}, '-' = Any): ") or cur_nic
            if nic == "-":
                nic = ""
            try:
                return normalize_allow_source({"address": addr, "netmask": mask, "nic": nic})
            except ValueError as exc:
                print(bad(f"      {exc}. Try again ('-' = Any).", stream=sys.stderr), file=sys.stderr)

