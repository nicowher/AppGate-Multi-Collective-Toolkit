"""Menu 7: STIG hardening over SSH (the CLI part of the CEDC customization SOP).

The SOP's appgate-stig-hardening.sh, rebuilt so it can be previewed and run
twice safely. One script, two modes:

  check   read only: for each setting, print STIG_SAME or STIG_DIFF
  apply   for each setting that differs: set it, read it back, print
          STIG_CHANGED (or STIG_FAIL naming the setting when it did not stick)

Checked first, before anything changes (STIG_FAIL pre ... and exit 1):
cz-config is present, the STIG customization is assigned (/opt/customization),
its DoD banner file exists, menu 3 has not unhardened the box (its sudoers
drop-in is there: setting nopasswd false would undo the scan prep), and cz has
a usable password hash.

The settings, in the SOP's order: customization/enabled, hardening/auditd,
audit=1 in kernel/cmdlineOptions, motd/issue.net and motd/issue (the banner
file), kernel/lockGrubEdit, users/0/encrypted-password (cz's hash from
/etc/shadow), users/0/nopasswd false, module_blacklist=usb_storage in
kernel/cmdlineOptions, hardening/blacklistUsbStorage, hardening/hardenSSH.

Differences from the SOP script: each kernel option is added only when it is
missing (the script appended it again on every run); nothing is set when it
already has the value; the cz hash is compared and set on the box and never
printed; there is no reboot prompt (the menu reboots in batches afterwards).
"""
import shlex
import sys
from typing import Dict, List, Sequence, Tuple, Union

from config import (
    ACAS_SUDOERS_DROPIN,
    DEBUG,
    SSH_LOG_PREVIEW,
    STIG_BANNER_FILE,
    STIG_CUSTOMIZATION_DIR,
    STIG_KERNEL_OPTIONS,
    STIG_REBOOT_COMMAND,
    STIG_SSH_TIMEOUT,
)

from .client import SSHSession

# (marker name, what the operator reads). Order is the SOP's.
STIG_SETTINGS: Tuple[Tuple[str, str], ...] = (
    ("customization/enabled", "appliance customization enabled"),
    ("hardening/auditd", "auditd hardening"),
    ("kernel/audit=1", "audit=1 kernel option"),
    ("motd/issue.net", "DoD banner (issue.net)"),
    ("motd/issue", "DoD banner (issue)"),
    ("kernel/lockGrubEdit", "GRUB edit locked"),
    ("users/0/encrypted-password", "cz password hash in cz-config"),
    ("users/0/nopasswd", "cz passwordless sudo off"),
    ("kernel/module_blacklist=usb_storage", "usb_storage kernel blacklist"),
    ("hardening/blacklistUsbStorage", "usb_storage blacklist hardening"),
    ("hardening/hardenSSH", "SSH hardening"),
)
_LABELS = dict(STIG_SETTINGS)
# Where cz's password hash is read on the box (a test points this at a fake file).
SHADOW_FILE = "/etc/shadow"
# Why a pre-check stopped the box, in words.
PRE_FAIL_REASONS = {
    "no-cz-config": "cz-config is missing; this is not an AppGate appliance",
    "no-customization": f"the STIG customization is not on this box ({STIG_CUSTOMIZATION_DIR} is missing); assign it in the Admin UI first",
    "no-banner": f"the DoD banner file is missing ({STIG_BANNER_FILE}); is the STIG customization assigned and enabled?",
    "acas-unhardened": "menu 3 has unhardened this box for a scan; harden it with menu 3 first",
    "no-cz-hash": "cz has no usable password hash in /etc/shadow; set the cz password first (menu 4)",
}


def stig_script(mode: str) -> str:
    """The root script for one box. mode is "check" or "apply"; every config value is shell-quoted."""
    if mode not in ("check", "apply"):
        raise ValueError(f"unknown STIG script mode: {mode}")
    cust = shlex.quote(STIG_CUSTOMIZATION_DIR)
    banner = shlex.quote(STIG_BANNER_FILE)
    dropin = shlex.quote(ACAS_SUDOERS_DROPIN)
    opts = [o for o in STIG_KERNEL_OPTIONS if o]
    audit_opt = shlex.quote(opts[0]) if opts else "''"
    usb_opt = shlex.quote(opts[1]) if len(opts) > 1 else "''"
    shadow = shlex.quote(SHADOW_FILE)
    return f"""
set -u
MODE={mode}
FAILS=0; CHANGED=0; DIFF=0
fail() {{ echo "STIG_FAIL $1"; FAILS=$((FAILS+1)); }}
done_exit() {{ echo "STIG_SUMMARY changed=$CHANGED diff=$DIFF fails=$FAILS"; echo STIG_DONE; [ "$FAILS" -eq 0 ]; exit $?; }}
echo STIG_START
# Checks first: nothing below runs on a box that is not ready for it.
command -v cz-config >/dev/null 2>&1 || {{ echo "STIG_FAIL pre no-cz-config"; FAILS=1; done_exit; }}
[ -d {cust} ] || {{ echo "STIG_FAIL pre no-customization"; FAILS=1; done_exit; }}
[ -f {banner} ] || {{ echo "STIG_FAIL pre no-banner"; FAILS=1; done_exit; }}
[ -e {dropin} ] && {{ echo "STIG_FAIL pre acas-unhardened"; FAILS=1; done_exit; }}
# cz's hash stays in this shell: it is compared and set here and never printed.
CZ_HASH=$(awk -F: '$1=="cz"{{print $2}}' {shadow} 2>/dev/null)
case "$CZ_HASH" in ""|"!"|"!!"|"*") echo "STIG_FAIL pre no-cz-hash"; FAILS=1; done_exit;; esac
BANNER_TEXT=$(cat {banner})

report() {{  # report <name> <same|diff|changed>
  case "$2" in
    same) echo "STIG_SAME $1";;
    diff) echo "STIG_DIFF $1"; DIFF=$((DIFF+1));;
    changed) echo "STIG_CHANGED $1"; CHANGED=$((CHANGED+1));;
  esac
}}

want_bool() {{  # want_bool <cz-config path> <true|false>
  cur=$(cz-config get -j "$1" </dev/null 2>/dev/null | tr -d ' "\\r\\n')
  if [ "$cur" = "$2" ]; then report "$1" same; return; fi
  if [ "$MODE" = check ]; then report "$1" diff; return; fi
  cz-config set -j "$1" "$2" </dev/null >/dev/null 2>&1 || {{ fail "$1 set"; return; }}
  cur=$(cz-config get -j "$1" </dev/null 2>/dev/null | tr -d ' "\\r\\n')
  if [ "$cur" = "$2" ]; then report "$1" changed; else fail "$1 verify"; fi
}}

want_text() {{  # want_text <cz-config path> <name> ; the value is in $WANT (never echoed)
  cur=$(cz-config get "$1" </dev/null 2>/dev/null)
  if [ "$cur" = "$WANT" ]; then report "$2" same; return; fi
  if [ "$MODE" = check ]; then report "$2" diff; return; fi
  cz-config set "$1" "$WANT" </dev/null >/dev/null 2>&1 || {{ fail "$2 set"; return; }}
  cur=$(cz-config get "$1" </dev/null 2>/dev/null)
  if [ "$cur" = "$WANT" ]; then report "$2" changed; else fail "$2 verify"; fi
}}

want_kernel_opt() {{  # want_kernel_opt <option>: add it to kernel/cmdlineOptions only when missing
  cur=$(cz-config get kernel/cmdlineOptions </dev/null 2>/dev/null)
  case " $cur " in *" $1 "*) report "kernel/$1" same; return;; esac
  if [ "$MODE" = check ]; then report "kernel/$1" diff; return; fi
  new=$(printf '%s %s' "$cur" "$1" | sed 's/^ *//')
  cz-config set kernel/cmdlineOptions "$new" </dev/null >/dev/null 2>&1 || {{ fail "kernel/$1 set"; return; }}
  cur=$(cz-config get kernel/cmdlineOptions </dev/null 2>/dev/null)
  case " $cur " in *" $1 "*) report "kernel/$1" changed;; *) fail "kernel/$1 verify";; esac
}}

want_bool customization/enabled true
want_bool hardening/auditd true
want_kernel_opt {audit_opt}
WANT="$BANNER_TEXT"; want_text motd/issue.net motd/issue.net
WANT="$BANNER_TEXT"; want_text motd/issue motd/issue
want_bool kernel/lockGrubEdit true
WANT="$CZ_HASH"; want_text users/0/encrypted-password users/0/encrypted-password
WANT=""
want_bool users/0/nopasswd false
want_kernel_opt {usb_opt}
want_bool hardening/blacklistUsbStorage true
# Last: hardening SSH may make cz-configd rewrite sshd's settings.
want_bool hardening/hardenSSH true
done_exit
"""


def reboot_script() -> str:
    """Reboot a few seconds after the command returns, so the SSH session ends cleanly first."""
    cmd = shlex.quote(STIG_REBOOT_COMMAND)
    return f"nohup sh -c 'sleep 3; {cmd}' >/dev/null 2>&1 & echo STIG_REBOOT_SCHEDULED"


def parse_result(text: str) -> Dict[str, object]:
    """The script's markers: {"same": [...], "diff": [...], "changed": [...], "fail": [...], "pre": "", "done": bool}."""
    out: Dict[str, object] = {"same": [], "diff": [], "changed": [], "fail": [], "pre": "", "done": False}
    for line in (text or "").splitlines():
        parts = line.strip().split(None, 2)
        if not parts:
            continue
        tag = parts[0]
        if tag == "STIG_DONE":
            out["done"] = True
        elif tag == "STIG_FAIL" and len(parts) > 2 and parts[1] == "pre":
            out["pre"] = parts[2].strip()
        elif tag in ("STIG_SAME", "STIG_DIFF", "STIG_CHANGED", "STIG_FAIL") and len(parts) > 1:
            key = tag[5:].lower()
            out[key].append(" ".join(parts[1:]))  # type: ignore[union-attr]
    return out


def describe(names: Sequence[str]) -> List[str]:
    """Readable names for setting markers (a failed one keeps its "set" / "verify" word)."""
    words = []
    for name in names:
        base, _, what = name.partition(" ")
        label = _LABELS.get(base, base)
        words.append(f"{label} ({what} failed)" if what else label)
    return words


class StigHarden(SSHSession):
    """SSH for menu 7. Address order comes from Target.ssh_endpoints, as for every SSH menu."""

    def check(self, host: Union[str, Sequence[str]]) -> str:
        """Read-only pass for the preview: which settings differ. Changes nothing."""
        return self._run(host, stig_script("check"), "check")

    def apply(self, host: Union[str, Sequence[str]]) -> str:
        """Set each setting that differs and read it back. Raises when a pre-check or a setting failed."""
        return self._run(host, stig_script("apply"), "apply")

    def reboot(self, host: Union[str, Sequence[str]]) -> str:
        """Schedule the reboot a few seconds out and return before the session drops.

        A fresh session: the pooled one from the apply may have been cut when
        hardening/hardenSSH made cz-configd rewrite sshd's settings.
        """
        result = self._with_ssh_endpoints(
            host, lambda c: self._sudo_script(c, reboot_script(), timeout=30), error="SSH failed (reboot)",
            fresh=True,
        )
        rc, text = result
        if rc != 0 or "STIG_REBOOT_SCHEDULED" not in text:
            raise ValueError(f"reboot was not scheduled (exit {rc})")
        return text

    def _run(self, host: Union[str, Sequence[str]], script: str, mode: str) -> str:
        """One script as root. Success needs STIG_DONE and no failure; otherwise the failing markers are raised."""
        if DEBUG:
            print(f"      DEBUG stig: {mode} script_len={len(script)} timeout={STIG_SSH_TIMEOUT}", file=sys.stderr)
        rc, text = self._with_ssh_endpoints(
            host, lambda c, s=script: self._sudo_script(c, s, timeout=STIG_SSH_TIMEOUT), error="SSH failed",
        )
        result = parse_result(text)
        # print(f"DEBUG stig: rc={rc} markers={[ln for ln in text.splitlines() if ln.startswith('STIG_')]}")
        if result["pre"]:
            raise ValueError(f"STIG check stopped: {PRE_FAIL_REASONS.get(str(result['pre']), result['pre'])}")
        if rc == 0 and result["done"] and not result["fail"]:
            return text
        failed = ", ".join(describe(result["fail"])) or (text.strip()[-SSH_LOG_PREVIEW:] if text else "no output")
        raise ValueError(f"STIG {mode} failed (exit {rc}): {failed}")
