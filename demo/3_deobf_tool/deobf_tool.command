#!/bin/bash
cd "$(dirname "$0")" || exit 1
source ../_lib/common.sh

run_one() {
  local so="$1" mode="$2" out="$3" rc gpr
  echo; echo "${B}>>> Đang giảm rối: $so${N}   (khoảng 10–60 giây)"
  mkdir -p "$out"
  DEMO_SCRIPTS="$SCRIPTS" "$PY" "$LIB_DIR/deob_any.py" "$so" "$out" "$mode" 2>&1 | grep -v open_so
  rc=${PIPESTATUS[0]}
  if [ "$rc" -ne 0 ]; then echo "${R}[x] Lỗi khi chạy (mã $rc), xem thông báo phía trên.${N}"; return 1; fi
  gpr="$(ls "$out"/*.gpr 2>/dev/null | head -1)"
  echo
  echo "${G}${B}==> XONG.${N} Kết quả nằm ở: $out"
  if [ -n "$gpr" ]; then
    printf '%s' "$gpr" | pbcopy 2>/dev/null && echo "    (đường dẫn project đã được copy vào clipboard)"
    echo
    read -r -p "Mở Ghidra để xem BEFORE/AFTER? [Enter = có, n = không]: " a
    if [ "$a" != "n" ] && [ "$a" != "N" ]; then
      "$GHIDRA_INSTALL_DIR/ghidraRun" >/dev/null 2>&1 &
      echo "Trong Ghidra: File > Open Project > dán đường dẫn:  $gpr"
      echo "Rồi bấm đúp ..._AFTER và so với ..._BEFORE (Window > Bookmarks, nhấn G để tới địa chỉ)."
    fi
  fi
}

banner "CÔNG CỤ GIẢM RỐI (deobf)" "File .so đã bị O-MVLL làm rối -> project Ghidra có chú thích + báo cáo"
check_ghidra_env || { pause_end; exit 1; }
echo
echo "Công cụ chạy theo kiểu ANNOTATE (ghi chú), KHÔNG sửa byte file .so."
echo "Đầu ra = project Ghidra (có BEFORE/AFTER) + report.txt, không phải file .so mới."

while true; do
  ask_path "Đường dẫn file .so cần giảm rối (kéo-thả hoặc gõ):" "$SAMPLES/thu_vien_so/libvalidate_license_str.so"
  so="$REPLY_PATH"
  if valid_so "$so"; then
    echo
    echo "${B}Chế độ:${N}  1) Tự động (cả chuỗi và BCF) [mặc định]   2) Chỉ StringEncoding   3) Chỉ ControlFlowBreaking"
    printf "  > "; read -r m
    case "$m" in 2) mode=strings;; 3) mode=bcf;; *) mode=auto;; esac
    stem="$(basename "$so" .so)"
    ask_path "Thư mục lưu kết quả (sẽ được tạo nếu chưa có):" "$OUT_DIR/${stem}_deob"
    run_one "$so" "$mode" "$REPLY_PATH"
  fi
  ask_again || break
done
pause_end
