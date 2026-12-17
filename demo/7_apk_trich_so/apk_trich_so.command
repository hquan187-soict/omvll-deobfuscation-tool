#!/bin/bash
cd "$(dirname "$0")" || exit 1
source ../_lib/common.sh

banner "TRÍCH THƯ VIỆN NATIVE TỪ APK" "Kéo-thả file .apk -> lấy các .so ARM64 -> (tuỳ chọn) chạy detector ngay"
if ! command -v unzip >/dev/null 2>&1; then echo "${R}[x] Máy không có lệnh unzip.${N}"; pause_end; exit 1; fi

while true; do
  ask_path "Đường dẫn file .apk:" "$ROOT/external/pydroid/challenge-pydroid.apk"
  apk="$REPLY_PATH"
  if [ ! -f "$apk" ]; then echo "${R}[x] Không thấy file: $apk${N}"; ask_again && continue || break; fi

  stem="$(basename "$apk" .apk)"
  dest="$OUT_DIR/apk_$stem"
  mkdir -p "$dest"
  if ! unzip -o -j "$apk" 'lib/arm64-v8a/*.so' -d "$dest" >/dev/null 2>&1; then
    echo "${Y}[!] APK này không có thư viện native arm64-v8a (lib/arm64-v8a/*.so).${N}"
    ask_again && continue || break
  fi

  echo; echo "${B}Các thư viện native ARM64 trong APK:${N}"
  libs=()
  while IFS= read -r f; do libs+=("$f"); done < <(ls "$dest"/*.so 2>/dev/null)
  i=1
  for f in "${libs[@]}"; do
    printf '  %s) %-32s %8s KB\n' "$i" "$(basename "$f")" "$(( $(wc -c < "$f") / 1024 ))"
    i=$((i+1))
  done
  echo "  (đã trích vào: ${dest#$ROOT/})"

  echo
  echo "${Y}Lưu ý: thư viện lớn (hàng chục MB, hàng nghìn hàm) có thể mất vài phút đến vài chục phút để Ghidra phân tích.${N}"
  printf "Chọn số thư viện để quét (Enter = bỏ qua): "; read -r n
  if [ -n "$n" ]; then
    sel="${libs[$((n-1))]:-}"
    if [ -z "$sel" ]; then echo "${R}Lựa chọn không hợp lệ.${N}"
    else
      echo; echo "${B}Chạy detector nào?${N}  1) StringEncoding   2) ControlFlowBreaking   3) Cả hai [mặc định]"
      printf "  > "; read -r d
      case "$d" in
        1) NO_PAUSE=1 bash "$DEMO_DIR/1_detector_stringencoding_omvll/detector_stringencoding.command" "$sel";;
        2) NO_PAUSE=1 bash "$DEMO_DIR/2_detector_bcf_omvll/detector_bcf.command" "$sel";;
        *) NO_PAUSE=1 bash "$DEMO_DIR/1_detector_stringencoding_omvll/detector_stringencoding.command" "$sel"
           NO_PAUSE=1 bash "$DEMO_DIR/2_detector_bcf_omvll/detector_bcf.command" "$sel";;
      esac
      echo
      echo "${Y}Cách đọc kết quả: CLEAN nghĩa là KHÔNG thấy dấu vết kiểu O-MVLL v1.9.1 mà tool nhận diện."
      echo "Không có nghĩa là file chưa bị làm rối (mẫu 2022 dùng cơ chế khác).${N}"
    fi
  fi
  ask_again || break
done
pause_end
