#!/usr/bin/env bash
# run_eval.sh --- Tuan 12: tai lap MOT lenh toan bo so lieu cuoi (R9). Log co timestamp UTC.
set -euo pipefail
cd "$(dirname "$0")"
export GHIDRA_INSTALL_DIR=/opt/homebrew/opt/ghidra/libexec
export JAVA_HOME="$(/usr/libexec/java_home)"
PY=../venv/bin/python; TS=$(date -u +%Y%m%dT%H%M%SZ)
for s in w6_eval w10_emu_neon wC_eval "deob_main --eval"; do
  name=${s%% *}; log="runs/${TS}_${name}.log"; mkdir -p runs
  echo "# run_utc $(date -u +%FT%TZ) : $s" > "$log"
  $PY ghidra_scripts/$name.py ${s#$name} >> "$log" 2>&1
  echo "OK $log"
done
