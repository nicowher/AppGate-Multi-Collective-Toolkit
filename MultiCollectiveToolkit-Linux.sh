#!/bin/sh
# AppGate Multi-Collective Toolkit — thin OS wrapper.
# Menu/dispatch live in app/main.py (cli). Tools are app/tools/*.py.
#   ./MultiCollectiveToolkit-Linux.sh
#   ./MultiCollectiveToolkit-Linux.sh 1
#   ./MultiCollectiveToolkit-Linux.sh walk
cd "$(dirname "$0")"
if command -v python3 >/dev/null 2>&1; then
  PY=python3
else
  PY=python
fi
# Tells main.py this launcher restarts it on exit code 75 (menu S saved settings).
AGTK_LAUNCHER=1
export AGTK_LAUNCHER
while :; do
  "$PY" app/main.py "$@"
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
