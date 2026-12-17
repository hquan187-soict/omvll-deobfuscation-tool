#!/usr/bin/env bash
# run_eval.sh --- tai lap MOT lenh toan bo so lieu cuoi. Log co timestamp UTC -> results/runs/<UTC>_<ten>.log
#   w6_eval        : giai chuoi StringEncoding (3 mau _str)
#   w10_emu_neon   : B4 emulator + userop NEON
#   wC_eval        : CFF tren 16 mau co CFF, kiem chung dong + doi chung am
#   eval_all       : pipeline day du tren 33 .so moi to hop
#   detect3        : detector 3 ky thuat tren moi .so trong corpus
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/corpus"                                   # cac script dung duong dan tuong doi build/..., manifest.json
export GHIDRA_INSTALL_DIR="${GHIDRA_INSTALL_DIR:-/opt/homebrew/opt/ghidra/libexec}"
export JAVA_HOME="${JAVA_HOME:-$(/usr/libexec/java_home)}"
PY="$ROOT/venv/bin/python"; TS=$(date -u +%Y%m%dT%H%M%SZ); OUT="$ROOT/results/runs"; mkdir -p "$OUT"
mkdir -p "$ROOT/results/logs"
run() { local name=$1; shift; local log="$OUT/${TS}_${name}.log"
  echo "# run_utc $(date -u +%FT%TZ) : $*" > "$log"; "$PY" "$@" >> "$log" 2>&1; echo "OK $log"; }
run w6_eval      "$ROOT/eval/w6_eval.py"
run w10_emu_neon "$ROOT/tool/w10_emu_neon.py"
run wC_eval      "$ROOT/eval/wC_eval.py"
run eval_all     "$ROOT/eval/eval_all.py"
run detect3      "$ROOT/tool/detect3.py" build/*.so build/combo/*.so --json "$OUT/${TS}_detect3.json"
