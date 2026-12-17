#!/bin/bash
cd "$(dirname "$0")" || exit 1
source ../_lib/common.sh
banner "0. KIỂM TRA MÔI TRƯỜNG" "Xem máy đã đủ công cụ để chạy demo chưa"

ok()  { echo "  ${G}[✓]${N} $1"; }
bad() { echo "  ${R}[✗]${N} $1"; FAIL=1; }
FAIL=0

echo; echo "${B}Phân tích (Ghidra + PyGhidra)${N}"
if [ -x "$PY" ]; then ok "Python venv: $PY"; else bad "Thiếu Python venv: $PY"; fi
if [ -x "$PY" ] && "$PY" -c "import pyghidra" 2>/dev/null; then ok "Đã cài pyghidra"; else bad "Chưa import được pyghidra"; fi
if [ -d "$GHIDRA_INSTALL_DIR" ]; then ok "Ghidra: $GHIDRA_INSTALL_DIR"; else bad "Thiếu Ghidra: $GHIDRA_INSTALL_DIR"; fi
if [ -n "${JAVA_HOME:-}" ] && [ -d "$JAVA_HOME" ]; then ok "JAVA_HOME: $JAVA_HOME"; else bad "Không xác định được JAVA_HOME (cần JDK 21+ cho Ghidra)"; fi
for f in detect_omvll.py deob_strings.py deob_cfbreak.py cc_eval.py w6_eval.py; do
  if [ -f "$SCRIPTS/$f" ]; then ok "Tool: $f"; else bad "Thiếu tool: $f"; fi
done

echo; echo "${B}Tạo bản làm rối (O-MVLL)${N}"
if [ -x "$CLANG" ]; then ok "clang NDK r29"; else bad "Thiếu clang NDK r29: $CLANG"; fi
if [ -f "$OMVLL_PLUGIN" ]; then ok "Plugin O-MVLL: $(basename "$OMVLL_PLUGIN")"; else bad "Thiếu plugin O-MVLL"; fi
if [ -d "$OMVLL_PYLIB" ]; then ok "Python Lib của O-MVLL"; else bad "Thiếu Python-3.10.7/Lib"; fi
if /usr/bin/pgrep -q oahd 2>/dev/null; then ok "Rosetta đang chạy"; else bad "Rosetta chưa chạy (plugin là x86_64)"; fi

echo; echo "${B}Dữ liệu mẫu${N}"
n=$(ls "$SAMPLES"/thu_vien_so/*.so 2>/dev/null | wc -l | tr -d ' ')
if [ "$n" -gt 0 ]; then ok "$n file .so mẫu trong demo/samples/thu_vien_so"; else bad "Chưa có .so mẫu trong demo/samples/thu_vien_so"; fi
if [ -f "$CORPUS/manifest.json" ]; then ok "corpus/manifest.json"; else bad "Thiếu corpus/manifest.json"; fi

echo
if [ "$FAIL" -eq 0 ]; then echo "${G}${B}==> Máy đã sẵn sàng demo.${N}"; else echo "${R}${B}==> Còn thiếu mục [✗] ở trên, xử lý trước khi demo.${N}"; fi
pause_end
