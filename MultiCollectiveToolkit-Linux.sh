#!/bin/sh
# AppGate Multi-Collective Toolkit — thin OS wrapper.
# Menu/dispatch live in app/main.py (cli). Tools are app/tools/*.py.
#   ./MultiCollectiveToolkit-Linux.sh
#   sh MultiCollectiveToolkit-Linux.sh   (on a noexec mount, such as /home on RHEL STIG)
#   ./MultiCollectiveToolkit-Linux.sh 1
#   ./MultiCollectiveToolkit-Linux.sh walk
cd "$(dirname "$0")"
# Newest supported Python first (3.15 down to 3.11): plain python3 is often an
# older system Python (RHEL 9: 3.9, RHEL 8: 3.6) kept for the OS's own tools.
# Keep this list in step with PYTHON_SUPPORTED_MIN/MAX in app/config.py.
# main.py checks the version again and names the problem (E15).
PY=""
for v in 3.15 3.14 3.13 3.12 3.11; do
  if command -v "python$v" >/dev/null 2>&1; then
    PY="python$v"
    break
  fi
done
if [ -z "$PY" ]; then
  if command -v python3 >/dev/null 2>&1; then
    PY=python3
  else
    PY=python
  fi
fi
# Tells main.py this launcher restarts it on exit code 75 (menu S saved settings).
AGTK_LAUNCHER=1
export AGTK_LAUNCHER
while :; do
  # -B: write no .pyc caches. On RHEL STIG hosts fapolicyd trusts files by
  # hash, so caches written after the toolkit was trusted are refused later.
  "$PY" -B app/main.py "$@"
  rc=$?
  # Restart only for the interactive menu: with arguments, main.py never asks for it.
  if [ -z "$1" ] && [ "$rc" -eq 75 ]; then
    AGTK_RESTARTED=1
    export AGTK_RESTARTED
    continue
  fi
  break
done
if [ -z "$1" ]; then
  echo
  printf "Press Enter to close..."
  read -r _
fi
exit "$rc"
