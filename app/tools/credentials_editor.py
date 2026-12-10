"""Menu C: create or edit credentials.json from the menu instead of a text editor.

Why a menu: the file holds every Controller, API, SSH and SNMP secret plus the
NTP and allowed-sources lists, and a typo in it used to surface only when a
tool stopped with E12/E19/E21 mid-run. Here each value gets the same check the
tools use (following the current LAB_MODE and CNSA_STRICT), secrets are typed
hidden and twice, and nothing is written until the operator has seen every
change and confirmed.

Layout: 1) Global defaults, 2) Collectives (1 view, 2 add), V) Review, S) Save,
Q) Quit. Global and per-collective pages list the same fields; NTP servers and
allowed sources open their own levels. A collective field left empty inherits
the global value, the same rule the tools apply.

Saving: the file on disk must be unchanged since it was opened; the old file is
copied to "Old credentials/" (owner-only, newest CREDENTIALS_BACKUP_KEEP kept);
the new file is written to a temporary file, made owner-only, checked, then
swapped in. The main menu comes back; every tool reads the file when it starts.

Secrets are never printed, logged, or shown in DEBUG: only "set" / "empty" /
"changed".

This module is the editor core (navigation, the Global/Overrides field page,
review, save, the top loop). The rest lives in tools/credentials/: rules,
document, review, ask, and one mixin per page group (NTP, allowed sources,
SNMP, collectives, test login) that CredentialsEditor combines.
"""
import copy
import os
import sys
from typing import Any, Dict, List, Optional, Tuple

_APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

from config import CREDENTIALS_BACKUP_KEEP, CREDENTIALS_FILENAME, DEBUG
from core.color import bad, caution, dim, good  # noqa: E402
from core.fileperm import FilePermError, require_private_file
from core.overrides import ROW_KEYS, has_global_slot, join_global, marker_count, merge_by_key, split_global, top_level_markers
from core.utils import REPO_ROOT, clean_for_terminal, display_path, print_error, prompt_yes
from tools.credentials.ask import _ask, _pick, ask_secret, ask_value
from core.credfile import backup_file, write_document
from core.screen import page
from tools.credentials.document import (
    EditorError,
    file_digest,
    load_document,
    move_single_controller,
    rename_legacy,
)
from tools.credentials.login_check import LoginCheck
from tools.credentials.pages_allow import AllowPages
from tools.credentials.pages_collectives import CollectivePages
from tools.credentials.pages_ntp import NtpPages
from tools.credentials.pages_snmp import SnmpPages
from tools.credentials.review import _color_change, change_count, describe_changes
from tools.credentials.rules import (
    CREDENTIALS_PATH,
    DEFAULT_SSH_USER,
    FIELDS,
    SNMP_LEVELS,
    _lab,
    field_error,
    field_hint,
)


class _QuitEditor(Exception):
    """Q on any page: unwind to the top loop, which asks before discarding."""


class _SavedEditor(Exception):
    """S on any page saved the file: unwind to the top loop, which ends menu C (back to the main menu)."""


# ---------------------------------------------------------------- file I/O


# ---------------------------------------------------------------- change list


# ---------------------------------------------------------------- prompts


# ---------------------------------------------------------------- the editor


class CredentialsEditor(CollectivePages, SnmpPages, AllowPages, NtpPages, LoginCheck):
    """The open document, its starting copy, and the menus that change it. Nothing is written until save()."""

    def __init__(self, path: str = CREDENTIALS_PATH) -> None:
        """Load (or start) the document and apply the admin_* -> api_* rename so it shows in the change list."""
        self.path = path
        self.doc, self.digest = load_document(path)
        self.original = copy.deepcopy(self.doc)
        # Which original collective each row object is (by identity), so the
        # review can tell an edit from a remove-and-add even after a delete
        # shifts the list. Rows added later are not in this map.
        start_cols = self.doc.get("collectives") if isinstance(self.doc.get("collectives"), list) else []
        # The row objects themselves are kept too: once a deleted row is freed,
        # Python can give its id() to a newly added row, which then read as a
        # rename of the deleted collective.
        self._origin_rows = [row for row in start_cols if isinstance(row, dict)]
        self._origin = {id(row): i for i, row in enumerate(start_cols) if isinstance(row, dict)}
        self.renamed = rename_legacy(self.doc)
        self.renamed += move_single_controller(self.doc)
        self.saved = False

    # ----- shared helpers

    NAV_LINE = "   V) Review changes   S) Save   Q) Quit menu C"

    def nav(self, choice: str) -> bool:
        """V, S and Q on every page. True when handled here (V prints the review; S saves; Q unwinds to the top).

        S runs the same save as the top menu (every change shown, confirm,
        on-disk check, backup, owner-only write); after a save it unwinds to
        the top loop, which ends menu C. A declined or failed save stays on
        the page.
        """
        if choice == "v":
            self.review()
            return True
        if choice == "s":
            if self.save():
                raise _SavedEditor()
            return True
        if choice == "q":
            raise _QuitEditor()
        return False

    def collectives(self) -> List[Dict[str, Any]]:
        """The collectives list in the document, created when missing. Rows that are not objects are left alone and not shown."""
        cols = self.doc.get("collectives")
        if not isinstance(cols, list):
            cols = []
            self.doc["collectives"] = cols
        return cols

    def changes(self) -> List[str]:
        """The review tree: everything that differs from the file as opened."""
        cols = self.doc.get("collectives") if isinstance(self.doc.get("collectives"), list) else []
        origin = [self._origin.get(id(row)) for row in cols]
        return describe_changes(self.original, self.doc, origin)

    @staticmethod
    def _display(bucket: Dict[str, Any], key: str, secret: bool, *, colored: bool = True) -> str:
        """Value as shown on a page: secrets only set/empty. Set secrets green, empty dim (last column, so color cannot shift it)."""
        value = bucket.get(key)
        if value is not None and not isinstance(value, str):
            # true/false or a number: the tools stop on it (E21), so it must not read as empty.
            text = f"not text ({type(value).__name__}); tools stop with E21, enter a value"
            return caution(text) if colored else text
        if not isinstance(value, str) or not value.strip():
            return dim("empty") if colored else "empty"
        if secret:
            return good("set (hidden)") if colored else "set (hidden)"
        return clean_for_terminal(value)[:60]

    def _display_override(self, col: Dict[str, Any], key: str, secret: bool) -> str:
        """A collective field: its own value, or (dimmed) what it inherits from Global."""
        own = col.get(key)
        if isinstance(own, str) and own.strip():
            return self._display(col, key, secret)
        return dim(f"inherits global ({self._display(self.doc, key, secret, colored=False)})")

    def edit_field(self, bucket: Dict[str, Any], key: str, label: str, secret: bool, *, collective: bool) -> None:
        """Ask for one field until the value passes its check, or the operator keeps or clears it.

        Clearing a collective field removes it so the global value applies again;
        clearing a global field leaves it empty.
        """
        hint = field_hint(key)
        if hint:
            print(f"      {hint}")
        # The appliance SSH user is almost always cz: an empty Global field takes
        # it on Enter. A collective keeps "Enter = inherit global" instead.
        default_user = key == "ssh_username" and not collective and not str(bucket.get(key) or "").strip()
        if default_user:
            print(f"      Enter takes the usual appliance user: {DEFAULT_SSH_USER}.")
        while True:
            value = ask_secret(label) if secret else ask_value(label)
            if value == "" and default_user:
                value = DEFAULT_SSH_USER
            if value == "":
                return
            if value is None:
                if collective:
                    bucket.pop(key, None)
                else:
                    bucket[key] = ""
                print(f"      {label}: {'inherits global' if collective else 'cleared'}.")
                return
            if value == bucket.get(key):
                # Without this, re-typing the stored value looked like a change that
                # the review then did not list.
                print(f"      {label}: same as the current value; nothing changed.")
                return
            problem = field_error(key, value, bucket, self.doc)
            if problem:
                print(bad(f"      {label}: {problem}. Try again.", stream=sys.stderr), file=sys.stderr)
                continue
            bucket[key] = value
            if key in ("ssh_password", "api_password") and not _lab():
                # Not refused: this is the password the boxes use today. Flag it so
                # it is rotated later (menu 4 for the cz password).
                from core.prompts import stig_password_errors

                gaps = stig_password_errors(value)
                if gaps:
                    print(f"      WARNING: {label} does not meet the STIG rules (needs {', '.join(gaps)}). "
                          "Kept as entered; change it later.", file=sys.stderr)
            return

    # ----- field pages (Global and a collective's Overrides)

    def fields_page(self, bucket: Dict[str, Any], title: str, *, collective: bool) -> None:
        """Numbered fields plus the NTP and allowed-sources levels. B returns."""
        while True:
            page(f"creds:{title}")
            print(f"\n  {title}")
            for n, (key, label, secret) in enumerate(FIELDS, 1):
                shown = self._display_override(bucket, key, secret) if collective else self._display(bucket, key, secret)
                print(f"  {n:>2}) {label:<30} {shown}")
            # On a collective the "global" entry is not a row; the note says whether
            # the list adds to the global one or replaces it. On Global it is an
            # invalid row (E21), counted and marked so this page shows the problem.
            ntp_global, ntp_own = split_global(bucket.get("ntp_servers"))
            ntp_note = self._list_note(ntp_global, len(ntp_own), "server(s)", collective,
                                       marker_count(bucket.get("ntp_servers")))
            allow = bucket.get("allowed_sources")
            allow_note = self._list_note(has_global_slot(allow), self._allow_count(allow), "row(s)", collective,
                                         marker_count(allow))
            ntp_note = self._invalid_note(bucket, "ntp_servers") or ntp_note
            allow_note = self._invalid_note(bucket, "allowed_sources") or allow_note
            print(f"  {len(FIELDS) + 1:>2}) {'NTP servers >':<30} {ntp_note}")
            print(f"  {len(FIELDS) + 2:>2}) {'Allowed sources >':<30} {allow_note}")
            for i, (key, label, unit) in enumerate(SNMP_LEVELS, len(FIELDS) + 3):
                count = self._snmp_count(bucket.get(key))
                if key == "snmp_system":
                    # Named values, not a list: a collective that sets any uses only its own.
                    note = f"{count} {unit}" if count else ("inherits global" if collective else "none")
                else:
                    note = self._list_note(split_global(bucket.get(key))[0], count, unit, collective,
                                           marker_count(bucket.get(key)))
                print(f"  {i:>2}) {label + ' >':<30} {self._invalid_note(bucket, key) or note}")
            print("   B) Back")
            print(self.NAV_LINE)
            choice = _ask("Select a number, B, V, S or Q: ").lower()
            if choice == "b":
                return
            if self.nav(choice):
                continue
            if not choice.isdigit() or not 1 <= int(choice) <= len(FIELDS) + 2 + len(SNMP_LEVELS):
                print("      Invalid choice.", file=sys.stderr)
                continue
            n = int(choice)
            if n > len(FIELDS):
                level_key = ("ntp_servers", "allowed_sources") + tuple(k for k, _l, _u in SNMP_LEVELS)
                if self._guard_wrong_type(bucket, level_key[n - len(FIELDS) - 1]):
                    continue
            if n <= len(FIELDS):
                key, label, secret = FIELDS[n - 1]
                self.edit_field(bucket, key, label, secret, collective=collective)
            elif n == len(FIELDS) + 1:
                self.ntp_page(bucket, title, collective=collective)
            elif n == len(FIELDS) + 2:
                self.allow_types_page(bucket, title, collective=collective)
            elif n == len(FIELDS) + 3:
                self.snmp_users_page(bucket, title, collective=collective)
            elif n == len(FIELDS) + 4:
                self.snmp_system_page(bucket, title)
            else:
                self.snmp_extra_page(bucket, title, collective=collective)

    # The JSON type each list or object level must have in credentials.json.
    LEVEL_TYPES = {"ntp_servers": list, "allowed_sources": dict, "snmp_users": list,
                   "snmp_system": dict, "snmp_extra_lines": list}

    def _invalid_note(self, bucket: Dict[str, Any], key: str) -> str:
        """The page line for a stored value of the wrong JSON type, or "" (the normal note is shown)."""
        want = self.LEVEL_TYPES.get(key)
        value = bucket.get(key)
        if want is None or value is None or isinstance(value, want):
            return ""
        return bad(f"invalid ({type(value).__name__}); open to clear it")

    def _guard_wrong_type(self, bucket: Dict[str, Any], key: str) -> bool:
        """True (page not opened) when the stored value has the wrong JSON type and the operator keeps it.

        Opening such a page used to treat the value as empty, so Back or one
        edit silently replaced or deleted what was in the file. Now the value is
        named as invalid and changed only when the operator clears it (C).
        """
        want = self.LEVEL_TYPES.get(key)
        value = bucket.get(key)
        if want is None or value is None or isinstance(value, want):
            return False
        kind = "list" if want is list else "object"
        print(f"      {key} is stored as a JSON {type(value).__name__}, not a {kind}; the tools stop with E21 on it.",
              file=sys.stderr)
        answer = _ask("      C clears it so it can be set again here; Enter leaves the file as it is: ").lower()
        if answer == "c":
            del bucket[key]
            print(f"      {key} cleared (saved only when you save).")
        # print(f"DEBUG creds editor: wrong type {key}={type(value).__name__} cleared={answer == 'c'}")
        return True

    # ----- NTP servers

    @staticmethod
    def _row_number(count: int) -> Optional[int]:
        """Ask which row (1..count); None for a bad answer."""
        raw = _ask(f"      Which one (1-{count})? ")
        if raw.isdigit() and 1 <= int(raw) <= count:
            return int(raw)
        print("      Invalid row number.", file=sys.stderr)
        return None

    # ----- "global" in a collective's list (core/overrides.py)

    GLOBAL_KEYS = ("g", "global")

    @staticmethod
    def _own_rows(holder: Dict[str, Any], key: str, collective: bool = True) -> Tuple[List[Any], int]:
        """The stored list with any "global" entry moved to the front (once), and the index of the first own row.

        Pages number, edit and delete only rows from that index on, so the
        "global" entry is never shown as a row or removed by a row number; G is
        the one way to add or remove it. The list is rewritten only when the
        entry was elsewhere or repeated, so opening a page is not a change.

        On a Global page (collective False) "global" is invalid, so the list is
        returned as it is: the entry shows as a numbered row that D deletes.
        """
        rows = holder.get(key)
        if not collective:
            if not isinstance(rows, list):
                rows = []
                holder[key] = rows
            return rows, 0
        include, own = split_global(rows)
        want = join_global(include, own)
        if not isinstance(rows, list) or rows != want:
            holder[key] = want
            rows = want
        return rows, 1 if include else 0

    @staticmethod
    def _toggle_global(holder: Dict[str, Any], key: str) -> None:
        """G on a collective's list page: add or remove the "global" entry, keeping the own rows.

        A stored value that is not a list (hand-edited) is refused, not
        replaced: split_global reads it as empty, so G would drop it unseen.
        """
        current = holder.get(key)
        if current is not None and not isinstance(current, list):
            print(f"      This value is not a list ({type(current).__name__}); delete it first, then use G.",
                  file=sys.stderr)
            return
        include, own = split_global(current)
        holder[key] = join_global(not include, own)
        print("      Global entries: " + ("included." if not include else "not included."))

    @staticmethod
    def _global_status(include: bool, own_count: int) -> str:
        """The line under a collective's list title: what the tools will use from it."""
        if include:
            return "      Global entries: included (G toggles). The tools use the global list plus the rows below; a row that matches a global one replaces it."
        if own_count:
            return "      Global entries: not included (G toggles). The rows below replace the global list."
        return "      Global entries: not included (G toggles). No rows here, so the global list is used."

    def _merged_list(self, col: Dict[str, Any], key: str) -> Tuple[List[Tuple[Any, str]], str]:
        """The list a tool would use for this collective, each row tagged "own" or "global", and the overall source.

        The tools' rule (own list replaces global; with "global" it is global
        plus own, an own row with a matching key replacing the global one) but
        without their row checks, so a bad row is shown, never a halt.
        """
        include, own = split_global(col.get(key))
        _g, glob = split_global(self.doc.get(key))
        if own and not include:
            return [(r, "own") for r in own], "own"
        if not include:
            return [(r, "global") for r in glob], "global"
        # The tools' own key per list (core.overrides.ROW_KEYS), so this view cannot drift from a run.
        merged = merge_by_key(glob, own, ROW_KEYS[key])
        tagged = [(r, "own" if any(r is o for o in own) else "global") for r in merged]
        return tagged, "global + own" if own else "global"

    @staticmethod
    def _list_note(include: bool, count: int, unit: str, collective: bool, markers: int = 0) -> str:
        """The fields-page note for one list: count, and for a collective whether global is inherited or added.

        On Global, markers ("global" entries, invalid there) are counted as rows
        and named, matching the list page where each is a row to delete.
        """
        if not collective:
            total = count + markers
            text = f"{total} {unit}" if total else "none"
            return f'{text}, {markers} invalid ("global")' if markers else text
        if include:
            return f"global + {count} {unit}"
        return f"{count} {unit} (replaces global)" if count else "inherits global"

    # ----- allowed sources

    # ----- SNMP users, system info, extra lines

    # ----- collectives

    # ----- Controller CA file

    # ----- test login

    # ----- review, save, quit

    def review(self) -> None:
        """Print every change since the file was opened."""
        lines = self.changes()
        print("\n  Changes not saved yet:" if lines else "\n  No changes.")
        for line in lines:
            # Indented tree: the line's own leading spaces show its level.
            print(f"    {_color_change(line)}")
        for place in top_level_markers(self.doc):
            # The tools refuse the file until this is gone (E21).
            print(f"    {caution('WARNING')}: \"global\" in Global {place} makes the file invalid for the tools; delete it there.")
        for warning in self.snmp_warnings():
            print(caution(f"    WARNING {warning}: sysName and sysUpTime will not be readable as that user."))

    def save(self) -> bool:
        """Show every change, confirm, then back up and write. True when the file was written.

        Stops without writing when credentials.json changed on disk since menu C
        opened it, so an edit made in another program is never overwritten.
        """
        lines = self.changes()
        if not lines:
            print("      No changes to save.")
            return False
        if not [c for _i, c in self._rows()]:
            print("      WARNING: no collectives yet. Every tool needs at least one Controller.", file=sys.stderr)
        self.review()
        # Advice in the save review: a collective no tool can use yet (E06 at the next run).
        for _i, col in self._rows():
            note = self.missing_ca_note(col)
            if note:
                print(caution(f"    {note}"))
        if not prompt_yes(f"\n      Save these changes to {CREDENTIALS_FILENAME}? [y/N]: "):
            print("      Not saved.")
            return False
        if file_digest(self.path) != self.digest:
            print_error("E24", f"{CREDENTIALS_FILENAME} changed on disk since menu C opened it. Nothing was written.",
                        "Reopen menu C to edit the current file.")
            raise EditorError("changed on disk")
        try:
            backup = backup_file(self.path, keep=CREDENTIALS_BACKUP_KEEP) if self.digest else ""
            write_document(self.path, self.doc)
        except (OSError, FilePermError) as exc:
            print_error("E24", f"Could not save {CREDENTIALS_FILENAME}: {exc}",
                        "The old file is unchanged. Check permissions on the project folder.")
            return False
        if backup:
            print(f"      Previous file kept as {os.path.relpath(backup, REPO_ROOT)}.")
        print(f"      Saved {display_path(self.path)}.")
        self.saved = True
        self._offer_ca_cleanup()
        return True

    def _offer_ca_cleanup(self) -> None:
        """After a save that removed collectives: name their CA files in certs/ and offer to delete them (default keep).

        Deleting a collective used to leave its CA file behind with no word. A
        stale trusted CA then stayed on disk and would be trusted again,
        without the operator placing a file, by a later collective with the
        same FQDN or IP. A file another collective still uses is never offered.
        """
        from core.ca_pin import ca_candidates

        def _hosts(doc: Any) -> set:
            rows = doc.get("collectives") if isinstance(doc, dict) else None
            out = set()
            for row in rows if isinstance(rows, list) else []:
                if isinstance(row, dict):
                    for key in ("fqdn", "agip"):
                        host = str(row.get(key) or "").strip()
                        if host:
                            out.add(host.lower())
            return out

        kept = _hosts(self.doc)
        gone = _hosts(self.original) - kept
        in_use = {os.path.normcase(f) for h in kept for f in ca_candidates(h)}
        files = sorted({f for h in gone for f in ca_candidates(h)
                        if os.path.isfile(f) and os.path.normcase(f) not in in_use})
        # print(f"DEBUG ca cleanup: removed hosts={sorted(gone)} files={len(files)}")
        if not files:
            return
        print("      CA files of the removed collective(s) are still in certs:")
        for path in files:
            print(f"        {os.path.basename(path)}")
        if not prompt_yes("      Delete them? [y/N]: "):
            print("      Kept.")
            return
        for path in files:
            try:
                os.remove(path)
                print(f"      Deleted {os.path.basename(path)}.")
            except OSError as exc:
                print(f"      Could not delete {os.path.basename(path)}: {exc}", file=sys.stderr)

    def run(self) -> bool:
        """Top menu loop. True when a save happened (main.py then returns to the main menu).

        Ctrl+C anywhere returns here and asks before discarding, so a stray
        Ctrl+C in a sub-page never loses the edits.
        """
        if self.renamed:
            print("      Old layout updated on save (shown in Review): " + "; ".join(self.renamed))
        while True:
            try:
                pending = change_count(self.changes())
                page("creds:top")
                print("\n  Set up credentials" + (caution(f"  ({pending} unsaved change(s))") if pending else ""))
                print("   1) Global defaults")
                print("   2) Collectives")
                print("   V) Review changes   S) Save   Q) Quit")
                # B is accepted as Q: every sub-page offers B) Back, so an operator
                # backing out reaches this menu with B and expects it to leave too.
                choice = _pick("Select 1, 2, V, S or Q: ", ["1", "2", "v", "s", "q", "b"])
                if choice == "1":
                    self.fields_page(self.doc, "Global defaults", collective=False)
                elif choice == "2":
                    self.collectives_page()
                elif choice == "v":
                    self.review()
                elif choice == "s":
                    if self.save():
                        return True
                elif choice in ("q", "b"):
                    if not self.changes() or prompt_yes("      Discard your unsaved changes? [y/N]: "):
                        return False
            except _SavedEditor:
                # S on a sub-page saved the file: menu C is done.
                return True
            except _QuitEditor:
                # Q on a sub-page: the same question as Q here; No returns to this menu.
                if not self.changes() or prompt_yes("      Discard your unsaved changes and leave menu C? [y/N]: "):
                    return False
            except SystemExit as exc:
                # A step that stopped with an error (E15 when a package cannot
                # load) used to end menu C at once and lose every unsaved edit.
                # Stay on the menu; a kill (SIGTERM/SIGHUP, 143) still exits.
                if exc.code == 143:
                    raise
                pending = change_count(self.changes())
                print("      That step stopped (see the message above)."
                      + (f" Your {pending} unsaved change(s) are kept; save with S." if pending else ""))
            except KeyboardInterrupt:
                print()
                if not self.changes():
                    return False
                try:
                    if prompt_yes("      Discard your unsaved changes and leave menu C? [y/N]: "):
                        return False
                except KeyboardInterrupt:
                    return False


def main() -> bool:
    """Menu C entry. True after a save (main.py forgets cached Controller and box answers, then shows the menu)."""
    if DEBUG:
        # Paths and counts only: never a value from the file.
        print(f"      DEBUG creds editor: file={CREDENTIALS_PATH} exists={os.path.isfile(CREDENTIALS_PATH)}", file=sys.stderr)
    try:
        editor = CredentialsEditor(CREDENTIALS_PATH)
    except EditorError as exc:
        print_error("E24", str(exc), "Fix the file in a text editor, or move it aside to start a new one.")
        return False
    if editor.digest is None:
        print(f"      No {CREDENTIALS_FILENAME} yet; a new one will be created when you save.")
    else:
        try:
            require_private_file(editor.path)
        except (FilePermError, OSError):
            print(f"      WARNING: {CREDENTIALS_FILENAME} can be read by other users. Saving makes it owner-only.",
                  file=sys.stderr)
    try:
        saved = editor.run()
    except EditorError:
        return False
    if saved:
        # Every tool reads credentials.json when it starts, so the next run uses it.
        print("      Back to the main menu; the next tool run uses the saved file.")
    return saved


if __name__ == "__main__":
    main()
