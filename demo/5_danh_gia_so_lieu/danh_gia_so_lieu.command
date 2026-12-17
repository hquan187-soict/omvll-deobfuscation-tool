#!/bin/bash
cd "$(dirname "$0")" || exit 1
source ../_lib/common.sh

run_eval() {   # $1 = nhãn, $2... = lệnh
  local label="$1"; shift
  mkdir -p "$OUT_DIR/logs"
  local log="$OUT_DIR/logs/eval_$(echo "$label" | tr ' /' '__').log"
  echo; echo "${B}>>> $label${N}"
  echo "    (chạy trên toàn bộ corpus, có thể mất 1–3 phút; log lưu ở ${log#$ROOT/})"
  ( cd "$CORPUS" && "$@" 2>&1 | grep -v open_so ) | tee "$log"
}

banner "ĐÁNH GIÁ SỐ LIỆU (chạy lại các con số trong báo cáo)" "Chạy trên corpus 12 file .so có đáp án chuẩn (manifest.json)"
check_ghidra_env || { pause_end; exit 1; }

while true; do
  echo
  echo "  ${B}1)${N} Giải mã chuỗi (Module 1): recall/precision, baseline, đối chứng âm   [~2–3 phút]"
  echo "  ${B}2)${N} Detector StringEncoding: confusion matrix, ablation, so với APKiD     [~1 phút]"
  echo "  ${B}3)${N} Nhận diện wrapper ControlFlowBreaking (Module 2): 3 dương / 9 âm     [~1 phút]"
  echo "  ${B}4)${N} Cyclomatic Complexity: clean / ghidra_raw / after_deob               [~1 phút]"
  echo "  ${B}q)${N} Thoát"
  printf "  > "; read -r c
  case "$c" in
    1) run_eval "Module1 giai ma chuoi" "$PY" "$SCRIPTS/w6_eval.py";;
    2) run_eval "Detector StringEncoding" "$PY" "$SCRIPTS/detect_omvll.py" corpus --dir . --manifest manifest.json;;
    3) run_eval "Module2 wrapper BCF" "$PY" "$SCRIPTS/deob_cfbreak.py" eval --dir . --manifest manifest.json --gt bcf_ground_truth.json;;
    4) run_eval "Cyclomatic Complexity" "$PY" "$SCRIPTS/cc_eval.py" eval --dir . --manifest manifest.json --gt bcf_ground_truth.json;;
    q|Q) break;;
    *) echo "Chọn 1–4 hoặc q.";;
  esac
done
pause_end
