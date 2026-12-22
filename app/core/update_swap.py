"""Toolkit update and rollback: the swap done at start-up, before anything else is imported.

Menu U (release zips only) downloads and checks a new release, unpacks it
into .update/staged/ and writes .update/pending.json, which names the tree
to install ("staged", or "previous" for a rollback). The marker is written
last and atomically: it is what commits a stage, so a failed write leaves
nothing that the next start would install. The files are not
replaced then: Windows keeps the bundled packages' .pyd files open while the
toolkit runs, so app/vendor/site cannot be moved. The next start calls
run_pending() first (main.py, before core.vendor loads any package), which:

  1. carries the settings the operator changed into the incoming config.py:
     a value is carried only when it differs from this release's untouched
     config.py (app/.release-config.py), so a new release's own changed
     defaults are kept; without that copy only the menu S settings are
     carried (settings the new version removed are listed);
  2. moves each top-level item the incoming tree has from the install into
     .update/previous.new/ and the incoming one into its place, undoing every
     move if one fails, so a half-swapped install is never left;
  3. keeps the operator's data where it is: credentials.json, certs/,
     reports/ and Old credentials/ are never moved;
  4. makes .update/previous/ the version just replaced, so menu U can roll
     back. A rollback is the same swap with .update/previous/ as the
     incoming tree; that folder is not moved when the rollback is staged, so
     a later stage cannot delete the only earlier version.

The Windows launcher is never moved: cmd.exe re-reads the running .bat by
name after Python exits, so a replaced or missing .bat would run the wrong
lines. A changed .bat is written beside it as .bat.new for the operator to
swap after closing the window. The Linux and macOS launchers are replaced by
rename, which is safe: sh keeps the file it is running open.

On Linux with fapolicyd, every swapped file needs trusting again before it
can load, so instead of restarting at once the exact fapolicyd-cli commands
are printed and the toolkit stops.

Standard library only: this runs before vendor/site is on sys.path.
"""
import ast
import json
import os
import re
import shutil
import sys
from typing import Dict, FrozenSet, List, Optional, Tuple

APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(APP_DIR)
# The next start runs code from this folder. Menu U creates it with the process
# umask and does not restrict it to this account, unlike reports and credentials.
UPDATE_DIR = os.path.join(REPO_ROOT, ".update")
STAGED_DIR = os.path.join(UPDATE_DIR, "staged")
PREVIOUS_DIR = os.path.join(UPDATE_DIR, "previous")
PENDING_FILE = os.path.join(UPDATE_DIR, "pending.json")
# The trees a marker may name. Only these two: a marker never points elsewhere.
_PENDING_TREES = ("staged", "previous")


def _tree_dir(tree: str) -> str:
    """The folder a marker's tree name means, looked up now (not when the module loaded)."""
    return {"staged": STAGED_DIR, "previous": PREVIOUS_DIR}.get(tree, "")
# Records, inside a swapped-out tree, the items the swap added (they did not
# exist before), so a rollback removes them instead of leaving them behind.
MANIFEST_NAME = ".update-manifest.json"
# The operator's data: never moved by an update or a rollback.
KEEP_NAMES = frozenset({"credentials.json", "certs", "reports", "Old credentials", ".update"})
WINDOWS_LAUNCHER = "MultiCollectiveToolkit-Windows.bat"
# The untouched config.py of the release a tree came from. It sits in app/, so
# it moves with app/ on every swap and each tree (current, previous) keeps its
# own. The merge compares against it to tell an operator's value from a default.
RELEASE_CONFIG_NAME = ".release-config.py"
# Line breaks as Python's parser counts them; str.splitlines also breaks on
# form feeds and other separators, which would shift the line numbers ast gives.
_LINE_BREAKS = re.compile(r"(?<=\r\n)|(?<=\n)|(?<=\r)(?!\n)")
# Exit code the launchers restart on (same as main.RESTART_EXIT_CODE).
RESTART_EXIT_CODE = 75


def read_version(root: str) -> str:
    """The release version an install or staged tree carries (app/vendor/RELEASE), or "" when it has none."""
    try:
        with open(os.path.join(root, "app", "vendor", "RELEASE"), encoding="utf-8") as fh:
            return fh.read(40).strip()
    except OSError:
        return ""


def _split_lines(text: str) -> List[str]:
    """Lines with their endings, split only where Python's parser starts a new line."""
    parts = _LINE_BREAKS.split(text)
    return [p for p in parts if p] if parts else []


def _literal_assignments(text: str) -> Dict[str, Tuple[int, int, str]]:
    """NAME -> (first line, last line, value source) for each top-level NAME = <literal> assigned exactly once.

    Only literals (numbers, text, True/False/None, tuples and lists of them):
    a derived line such as SSH_STRICT_HOST_KEY = not LAB_MODE is the new
    version's logic, not an operator value, so it is never carried over. A
    name assigned twice is left out, as menu S refuses to edit one. The value
    text is sliced from the parser's line and column offsets (UTF-8 bytes)
    once per setting; ast.get_source_segment rescanned the file each time.
    """
    tree = ast.parse(text)
    encoded = [line.encode("utf-8") for line in _split_lines(text)]
    seen: Dict[str, int] = {}
    found: Dict[str, Tuple[int, int, str]] = {}
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if isinstance(target, ast.Name):
                    seen[target.id] = seen.get(target.id, 0) + 1
            if len(targets) != 1 or not isinstance(targets[0], ast.Name) or node.value is None:
                continue
            try:
                ast.literal_eval(node.value)
            except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
                continue
            v = node.value
            first, last = v.lineno, v.end_lineno or v.lineno
            if first == last:
                raw = encoded[first - 1][v.col_offset:v.end_col_offset]
            else:
                raw = b"".join([encoded[first - 1][v.col_offset:]] + encoded[first:last - 1]
                               + [encoded[last - 1][:v.end_col_offset]])
            found[targets[0].id] = (node.lineno, node.end_lineno or node.lineno, raw.decode("utf-8"))
    return {name: v for name, v in found.items() if seen.get(name) == 1}


def _same_value(a: str, b: str) -> bool:
    """True when two literal sources mean the same value (formatting and comments aside)."""
    try:
        return ast.literal_eval(a) == ast.literal_eval(b)
    except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
        return False


def merge_config(old_text: str, new_text: str, base_text: Optional[str] = None,
                 carry_names: FrozenSet[str] = frozenset()) -> Tuple[str, List[str], List[str]]:
    """Carry the operator's changed settings into the incoming config.py. Returns (text, carried, removed).

    base_text is the untouched config.py of the release now installed. A
    setting is carried when it is a literal in both files, its value differs,
    and the operator changed it (the installed value differs from base_text).
    Carrying every differing value put a new release's own changed defaults
    back to the old ones (a raised Python range, a tightened cipher list).
    Without base_text only the names in carry_names (the menu S settings) are
    considered. A file that does not parse is not merged: the incoming text
    comes back unchanged. Lines are replaced from the bottom up, so earlier
    line numbers stay valid.
    """
    try:
        old = _literal_assignments(old_text)
        new = _literal_assignments(new_text)
        base = _literal_assignments(base_text) if base_text is not None else None
    except (SyntaxError, ValueError):
        return new_text, [], []
    lines = _split_lines(new_text)
    carried: List[str] = []
    for name in sorted(new, key=lambda n: new[n][0], reverse=True):
        if name not in old or _same_value(old[name][2], new[name][2]):
            continue
        if base is not None and name in base:
            if _same_value(old[name][2], base[name][2]):
                continue  # the operator never changed it: keep the new release's value
        elif name not in carry_names:
            continue
        first, last, _new_src = new[name]
        end = "\n" if lines[last - 1].endswith(("\n", "\r")) else ""
        lines[first - 1:last] = [f"{name} = {old[name][2]}{end}"]
        carried.append(name)
    removed = sorted(n for n in old if n not in new)
    # print(f"DEBUG update: carried {len(carried)} settings, {len(removed)} removed")
    return "".join(lines), sorted(carried), removed


def menu_s_names(app_dir: str) -> FrozenSet[str]:
    """The setting names menu S edits (tools/settings.py EDITABLE), read without importing it.

    The fallback when no untouched release config.py is kept: those are the
    values an operator is expected to change. Read with ast, because this
    runs before vendor/site is on sys.path and tools.settings imports more.
    """
    try:
        with open(os.path.join(app_dir, "tools", "settings.py"), encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
    except (OSError, SyntaxError, ValueError):
        return frozenset()
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "EDITABLE" for t in node.targets) \
                and isinstance(node.value, (ast.Tuple, ast.List)):
            names = set()
            for item in node.value.elts:
                if isinstance(item, (ast.Tuple, ast.List)) and item.elts and isinstance(item.elts[0], ast.Constant) \
                        and isinstance(item.elts[0].value, str):
                    names.add(item.elts[0].value)
            return frozenset(names)
    return frozenset()


def _merge_config_into(incoming_root: str) -> Tuple[List[str], List[str]]:
    """Write the merged config.py into the incoming tree before the swap. Returns (carried, removed).

    The incoming tree keeps its own untouched config.py as app/.release-config.py
    (written here when the release did not bring one), so the next update can
    tell this release's defaults from the operator's values. A rollback tree
    already has its own copy, which stays as it is.
    """
    old_path = os.path.join(APP_DIR, "config.py")
    new_path = os.path.join(incoming_root, "app", "config.py")
    if not (os.path.isfile(old_path) and os.path.isfile(new_path)):
        return [], []
    with open(old_path, encoding="utf-8") as fh:
        old_text = fh.read()
    with open(new_path, encoding="utf-8") as fh:
        new_text = fh.read()
    incoming_base = os.path.join(incoming_root, "app", RELEASE_CONFIG_NAME)
    if not os.path.isfile(incoming_base):
        with open(incoming_base, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(new_text)
    base_text: Optional[str] = None
    try:
        with open(os.path.join(APP_DIR, RELEASE_CONFIG_NAME), encoding="utf-8") as fh:
            base_text = fh.read()
    except OSError:
        base_text = None
    carry = menu_s_names(APP_DIR) if base_text is None else frozenset()
    merged, carried, removed = merge_config(old_text, new_text, base_text, carry)
    with open(new_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(merged)
    return carried, removed


def _swap_in(incoming: str, backup: str) -> List[str]:
    """Move the install's items out to backup and the incoming items in. Returns notes for the operator.

    Every move is recorded; on a failure the moves are undone in reverse
    order, so the install is either the old version or the new one, never a
    mix. Items a previous swap added (listed in the incoming tree's manifest)
    are moved out too, so a rollback does not leave the newer version's files.
    """
    notes: List[str] = []
    skip = set(KEEP_NAMES)
    if os.name == "nt":
        skip.add(WINDOWS_LAUNCHER)
        notes += _stage_windows_launcher(incoming)
    added_before: List[str] = []
    manifest = os.path.join(incoming, MANIFEST_NAME)
    if os.path.isfile(manifest):
        try:
            with open(manifest, encoding="utf-8") as fh:
                added_before = [n for n in json.load(fh).get("added", []) if isinstance(n, str)]
        except (OSError, ValueError, AttributeError):
            added_before = []
        os.remove(manifest)
    names = sorted(n for n in os.listdir(incoming) if n not in skip)
    os.makedirs(backup)
    done: List[Tuple[str, bool]] = []  # (name, existed before)
    moved_out: List[str] = []
    try:
        for name in added_before:
            # Added by the swap being undone and not in the incoming tree: move it out of the way.
            dst = os.path.join(REPO_ROOT, name)
            if name not in names and name not in skip and os.path.lexists(dst) and os.sep not in name:
                os.replace(dst, os.path.join(backup, name))
                moved_out.append(name)
        for name in names:
            dst = os.path.join(REPO_ROOT, name)
            existed = os.path.lexists(dst)
            if existed:
                os.replace(dst, os.path.join(backup, name))
            try:
                os.replace(os.path.join(incoming, name), dst)
            except OSError:
                if existed:
                    os.replace(os.path.join(backup, name), dst)
                raise
            done.append((name, existed))
    except OSError:
        for name, existed in reversed(done):
            dst = os.path.join(REPO_ROOT, name)
            os.replace(dst, os.path.join(incoming, name))
            if existed:
                os.replace(os.path.join(backup, name), dst)
        for name in reversed(moved_out):
            os.replace(os.path.join(backup, name), os.path.join(REPO_ROOT, name))
        raise
    with open(os.path.join(backup, MANIFEST_NAME), "w", encoding="utf-8") as fh:
        json.dump({"added": [n for n, existed in done if not existed]}, fh)
    return notes


def _stage_windows_launcher(incoming: str) -> List[str]:
    """A changed Windows launcher goes beside the running one as .bat.new; an unchanged one needs nothing."""
    new_bat = os.path.join(incoming, WINDOWS_LAUNCHER)
    cur_bat = os.path.join(REPO_ROOT, WINDOWS_LAUNCHER)
    if not os.path.isfile(new_bat):
        return []
    try:
        with open(new_bat, "rb") as fh:
            new_bytes = fh.read()
        with open(cur_bat, "rb") as fh:
            same = fh.read() == new_bytes
    except OSError:
        same = False
    if same:
        return []
    with open(cur_bat + ".new", "wb") as fh:
        fh.write(new_bytes)
    return [
        f"The Windows launcher changed. After closing this window, replace {WINDOWS_LAUNCHER} "
        f"with {WINDOWS_LAUNCHER}.new (the running one cannot be replaced while it runs)."
    ]


def _fapolicyd_present() -> bool:
    """True on a Linux host with fapolicyd installed: swapped files must be trusted again before they load."""
    return sys.platform.startswith("linux") and os.path.isdir("/etc/fapolicyd")


def write_pending(action: str, version: str, tree: str) -> None:
    """Commit a stage: write .update/pending.json atomically (temporary file, then rename).

    tree is "staged" or "previous". Written last by menu U, after the tree is
    complete, so the next start installs only what this call committed; a
    failed write leaves no marker and nothing is installed.
    """
    if tree not in _PENDING_TREES or action not in ("update", "rollback"):
        raise ValueError(f"bad pending marker: {action}/{tree}")
    tmp = PENDING_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"action": action, "version": version, "tree": tree}, fh)
    os.replace(tmp, PENDING_FILE)


def clear_pending() -> None:
    """Withdraw a committed stage (before a new one replaces the staged tree)."""
    _drop(PENDING_FILE)
    _drop(PENDING_FILE + ".tmp")


def read_pending() -> Tuple[str, str]:
    """(action, tree) from the marker, or ("", "") when there is none or it cannot be trusted."""
    try:
        with open(PENDING_FILE, encoding="utf-8") as fh:
            pending = json.load(fh)
        action = str(pending.get("action", ""))
        # A marker without "tree" came from the first updater build, whose
        # rollback moved previous/ into staged/: both meant staged/.
        tree = str(pending.get("tree", "staged"))
    except (OSError, ValueError, AttributeError):
        return "", ""
    if action not in ("update", "rollback") or tree not in _PENDING_TREES:
        return "", ""
    return action, tree


def run_pending() -> Optional[int]:
    """Start-up: apply a staged update or rollback. None when there is nothing to do; else the exit code to stop with.

    A marker that cannot be read, or that names a missing tree, is dropped
    with a note and the toolkit starts as it is. A failed swap keeps the
    current version (every move undone); a failed update's staged tree is
    removed so the next start does not try again, and a failed rollback
    leaves .update/previous/ in place so it can be tried again.
    """
    if not os.path.isfile(PENDING_FILE):
        return None
    action, tree = read_pending()
    incoming = _tree_dir(tree)
    if not tree or not os.path.isdir(incoming):
        clear_pending()
        print("      A staged update could not be read; starting the current version.", file=sys.stderr)
        return None
    before = read_version(REPO_ROOT) or "(unknown)"
    after = read_version(incoming) or "(unknown)"
    swapped_out = PREVIOUS_DIR + ".new"
    shutil.rmtree(swapped_out, ignore_errors=True)
    try:
        carried, removed = _merge_config_into(incoming)
        notes = _swap_in(incoming, swapped_out)
    except OSError as exc:
        # print(f"DEBUG update: swap failed {type(exc).__name__}")
        shutil.rmtree(swapped_out, ignore_errors=True)
        if incoming == STAGED_DIR:
            shutil.rmtree(STAGED_DIR, ignore_errors=True)
        clear_pending()
        print(f"      Could not switch to {after} ({exc}); still on {before}. Stage it again from menu U.",
              file=sys.stderr)
        return None
    # The swap is done: clear the marker first, so nothing below can make the
    # next start try again with an almost empty tree.
    clear_pending()
    if incoming == STAGED_DIR:
        shutil.rmtree(STAGED_DIR, ignore_errors=True)
    word = "Rolled back" if action == "rollback" else "Updated"
    kept = _keep_previous(swapped_out)
    print(f"      {word} from {before} to {after}." + (" The replaced version is kept for a rollback (menu U)."
                                                    if kept else ""))
    if carried:
        print(f"      Your settings carried into the new config.py: {', '.join(carried)}")
    if removed:
        print(f"      Settings this version no longer has (dropped): {', '.join(removed)}")
    for note in notes:
        print(f"      {note}")
    if _fapolicyd_present():
        print("      fapolicyd is installed: trust the new files before starting again:")
        print(f"        sudo fapolicyd-cli --file delete {REPO_ROOT}/")
        print(f"        sudo fapolicyd-cli --file add {REPO_ROOT}/")
        print("        sudo fapolicyd-cli --update")
        return 0
    if notes or len(sys.argv) > 1 or not os.environ.get("AGTK_LAUNCHER"):
        print("      Start the toolkit again to use it.")
        return 0
    return RESTART_EXIT_CODE


def _keep_previous(swapped_out: str) -> bool:
    """Make the version just replaced the rollback copy. False (with a warning) when that fails.

    The old rollback copy is renamed aside first and deleted after, so a file
    in it that cannot be deleted (held open, read-only) no longer stops the
    rename. If even that fails, the older copy stays in place, still a whole
    tree, and the just-replaced one is left as previous.new; the update itself
    already succeeded, so this only warns.
    """
    trash = PREVIOUS_DIR + ".old"
    try:
        shutil.rmtree(trash, ignore_errors=True)
        if os.path.isdir(PREVIOUS_DIR):
            os.replace(PREVIOUS_DIR, trash)
        os.replace(swapped_out, PREVIOUS_DIR)
    except OSError as exc:
        # print(f"DEBUG update: keep previous failed {type(exc).__name__}")
        print(f"      Could not keep the replaced version for a rollback ({exc}); it is in {swapped_out}.",
              file=sys.stderr)
        return False
    shutil.rmtree(trash, ignore_errors=True)
    return True


def _drop(path: str) -> None:
    """Remove a file if it is there; a leftover marker must not stop the toolkit from starting."""
    try:
        os.remove(path)
    except OSError:
        pass
