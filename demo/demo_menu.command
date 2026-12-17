#!/bin/bash
cd "$(dirname "$0")" || exit 1
source ./_lib/common.sh

while true; do
  banner "DEMO GIẢM RỐI MÃ NATIVE O-MVLL TRÊN ANDROID" "Chọn công cụ muốn chạy"
  echo
  echo "  ${B}0)${N} Kiểm tra môi trường"
  echo "  ${B}1)${N} Detector StringEncoding   (file .so có bị mã hóa chuỗi bằng O-MVLL không?)"
  echo "  ${B}2)${N} Detector ControlFlowBreaking (file .so có wrapper bẻ gãy luồng không?)"
  echo "  ${B}3)${N} Công cụ giảm rối          (.so -> project Ghidra có chú thích + báo cáo)"
  echo "  ${B}4)${N} Công cụ làm rối           (file .c -> .so làm rối bằng O-MVLL, kèm bản sạch)"
  echo "  ${B}5)${N} Mở Ghidra"
  echo "  ${B}q)${N} Thoát"
  echo
  printf "  > "; read -r c
  case "$c" in
    0) NO_PAUSE=1 bash ./0_kiem_tra_moi_truong/kiem_tra_moi_truong.command; read -r -p "Nhấn Enter để quay lại menu... " _;;
    1) NO_PAUSE=1 bash ./1_detector_stringencoding_omvll/detector_stringencoding.command;;
    2) NO_PAUSE=1 bash ./2_detector_bcf_omvll/detector_bcf.command;;
    3) NO_PAUSE=1 bash ./3_deobf_tool/deobf_tool.command;;
    4) NO_PAUSE=1 bash ./4_obf_tool/obf_tool.command;;
    5) NO_PAUSE=1 bash ./6_mo_ghidra/mo_ghidra.command; read -r -p "Nhấn Enter để quay lại menu... " _;;
    q|Q) break;;
  esac
done
