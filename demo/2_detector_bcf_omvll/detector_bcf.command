#!/bin/bash
cd "$(dirname "$0")" || exit 1
source ../_lib/common.sh

SUMMARY=""
scan_one() {
  local so="$1" name out n
  name="$(basename "$so" .so)"
  mkdir -p "$OUT_DIR/logs"
  echo; echo "${B}>>> Đang quét: $so${N}   (khoảng 5–30 giây)"
  out="$("$PY" "$SCRIPTS/deob_cfbreak.py" single "$so" 2>&1 | grep -v open_so)"
  printf '%s\n' "$out" | tee "$OUT_DIR/logs/detect_bcf_$name.log"
  n="$(printf '%s' "$out" | grep -o 'WRAPPERS tim thay: [0-9]*' | awk '{print $4}')"
  echo
  if [ -z "$n" ]; then
    echo "${R}==> Không đọc được kết quả, xem log phía trên.${N}"; n="LOI"
  elif [ "$n" -gt 0 ]; then
    echo "${R}${B}==> KẾT LUẬN: CÓ dấu vết O-MVLL ControlFlowBreaking: $n wrapper.${N}"
    echo "    real_entry = địa chỉ bản sao (clone) + 0x20 (bỏ qua 32 byte prologue giả)."
  else
    echo "${G}${B}==> KẾT LUẬN: KHÔNG thấy wrapper ControlFlowBreaking.${N}"
    echo "    Lưu ý: tool này chỉ nhắm ControlFlowBreaking (cơ chế v1.9.1); không nhận diện StringEncoding hay phiên bản."
  fi
  SUMMARY="${SUMMARY}\n  $(printf '%-34s wrapper=%s' "$name" "$n")"
}

banner "DETECTOR 2/2: O-MVLL ControlFlowBreaking" "Đưa file .so ARM64 vào, công cụ tìm wrapper (hàm gọi gián tiếp qua stack) của O-MVLL"
check_ghidra_env || { pause_end; exit 1; }

if [ -n "${1:-}" ]; then
  p="$(clean_path "$1")"
  if [ -d "$p" ]; then
    SUMMARY=""
    for f in "$p"/*.so; do [ -f "$f" ] && scan_one "$f"; done
    echo; echo "${B}===== TỔNG HỢP =====${N}"; printf '%b\n' "$SUMMARY"
  else
    valid_so "$p" && scan_one "$p"
  fi
  pause_end; exit 0
fi

while true; do
  echo
  echo "Gợi ý: kéo-thả file .so vào cửa sổ này rồi nhấn Enter, hoặc gõ đường dẫn."
  echo "Nếu nhập THƯ MỤC, công cụ sẽ quét mọi file .so trong đó."
  ask_path "Đường dẫn file .so (hoặc thư mục):" "$SAMPLES/thu_vien_so/libvalidate_license_bcf.so"
  p="$REPLY_PATH"; SUMMARY=""
  if [ -d "$p" ]; then
    for f in "$p"/*.so; do [ -f "$f" ] && scan_one "$f"; done
    echo; echo "${B}===== TỔNG HỢP =====${N}"; printf '%b\n' "$SUMMARY"
  elif valid_so "$p"; then
    scan_one "$p"
  fi
  ask_again || break
done
pause_end
