#!/bin/bash
cd "$(dirname "$0")" || exit 1
source ../_lib/common.sh

banner "MỞ GHIDRA" "Khởi động Ghidra, sau đó dùng File > Open Project để mở project cần xem"
if [ ! -d "$GHIDRA_INSTALL_DIR" ]; then echo "${R}[x] Không thấy Ghidra: $GHIDRA_INSTALL_DIR${N}"; pause_end; exit 1; fi
"$GHIDRA_INSTALL_DIR/ghidraRun" >/dev/null 2>&1 &
echo "${G}Đã mở Ghidra.${N}"
pause_end
