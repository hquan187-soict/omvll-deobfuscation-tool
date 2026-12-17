#!/bin/bash
cd "$(dirname "$0")" || exit 1
source ../_lib/common.sh

SUMMARY=""
scan_one() {
  local so="$1" name out verdict
  name="$(basename "$so" .so)"
  mkdir -p "$OUT_DIR/logs"
  echo; echo "${B}>>> Đang quét: $so${N}   (khoảng 5–30 giây)"
  out="$("$PY" "$SCRIPTS/detect_omvll.py" single "$so" 2>&1 | grep -v open_so)"
  printf '%s\n' "$out" | tee "$OUT_DIR/logs/detect_string_$name.log"
  verdict="$(printf '%s' "$out" | grep -o 'FILE VERDICT: [A-Z]*' | awk '{print $3}')"
  echo
  case "$verdict" in
    DETECTED) echo "${R}${B}==> KẾT LUẬN: CÓ dấu vết O-MVLL StringEncoding.${N}"
              echo "    (các chỉ dấu I1/I2/I3 xuất hiện ở hàm ghi phía trên)";;
    SUSPECT)  echo "${Y}${B}==> KẾT LUẬN: NGHI NGỜ (có vài chỉ dấu nhưng chưa đủ quy tắc).${N}";;
    CLEAN)    echo "${G}${B}==> KẾT LUẬN: KHÔNG thấy dấu vết StringEncoding.${N}"
              echo "    Lưu ý: detector này chỉ nhắm StringEncoding; nó không nhận diện ControlFlowBreaking và không cho biết phiên bản O-MVLL.";;
    *)        echo "${R}==> Không đọc được kết quả, xem log phía trên.${N}"; verdict="LOI";;
  esac
  SUMMARY="${SUMMARY}\n  $(printf '%-34s %s' "$name" "$verdict")"
}

banner "DETECTOR 1/2: O-MVLL StringEncoding" "Đưa file .so ARM64 vào, công cụ cho biết có dấu vết mã hóa chuỗi của O-MVLL hay không"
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
  echo "Nếu nhập THƯ MỤC, công cụ sẽ quét mọi file .so trong đó (vd: demo/samples/thu_vien_so)."
  ask_path "Đường dẫn file .so (hoặc thư mục):" "$SAMPLES/thu_vien_so/libvalidate_license_str.so"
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
