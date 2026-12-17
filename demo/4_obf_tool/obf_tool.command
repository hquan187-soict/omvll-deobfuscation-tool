#!/bin/bash
cd "$(dirname "$0")" || exit 1
source ../_lib/common.sh

banner "CÔNG CỤ LÀM RỐI (obf) bằng O-MVLL v1.9.1" "File C gốc -> file .so ARM64 đã làm rối (kèm bản sạch để so sánh)"
check_obf_env || { pause_end; exit 1; }

# In trạng thái từng pass từ log của O-MVLL (log nằm ở ./omvll-logs/... theo thư mục chạy)
show_pass_status() {  # $1=file .c  $2=danh sách pass (tên trong log)
  local lg line p
  lg="$(ls -t omvll-logs/omvll-module-logs/aarch64/"$(basename "$1")"-omvll-*.log 2>/dev/null | head -1)"
  [ -z "$lg" ] && { echo "  (không thấy log O-MVLL để đối chiếu)"; return; }
  for p in $2; do
    line="$(grep "\[omvll::$p\] Changes" "$lg" | head -1)"
    case "$line" in
      *"not applied"*) echo "  ${R}${B}[!] $p: KHÔNG được áp dụng${N} (O-MVLL bỏ qua hàm này)";;
      *applied*)       echo "  ${G}[OK]${N} $p: đã áp dụng";;
      *)               echo "  (không đọc được trạng thái $p)";;
    esac
  done
}

while true; do
  ask_path "Đường dẫn file mã nguồn C gốc (.c):" "$SAMPLES/ma_nguon_c/validate_license.c"
  src="$REPLY_PATH"
  if [ ! -f "$src" ]; then echo "${R}[x] Không thấy file: $src${N}"; ask_again && continue || break; fi
  stem="$(basename "$src" .c)"

  echo
  echo "${B}Hàm cần làm rối${N} (Enter = '$stem'; nhiều hàm: cách nhau dấu phẩy; '*' = tất cả hàm trong file):"
  printf "  > "; read -r fn; [ -z "$fn" ] && fn="$stem"
  fn="$(printf '%s' "$fn" | tr -d '[:space:]')"
  fn_all=0; fn_list=""
  if [ "$fn" = "*" ]; then
    fn_all=1; cond="True"
  else
    for x in $(printf '%s' "$fn" | tr ',' ' '); do fn_list="$fn_list \"$x\","; done
    cond="func.name in ($fn_list)"
  fi

  echo
  echo "${B}Kỹ thuật làm rối:${N}"
  echo "  1) StringEncoding        (mã hóa chuỗi)   [mặc định]"
  echo "  2) ControlFlowBreaking   (bẻ gãy luồng)"
  echo "  3) ControlFlowFlattening (làm phẳng luồng)"
  echo "  4) StringEncoding + ControlFlowBreaking"
  echo "  5) StringEncoding + ControlFlowFlattening + ControlFlowBreaking"
  printf "  > "; read -r t
  use_str=0; use_bcf=0; use_cff=0; passes=""
  case "$t" in
    2) tech=bcf;     tech_vi="ControlFlowBreaking";           use_bcf=1;;
    3) tech=cff;     tech_vi="ControlFlowFlattening";         use_cff=1;;
    4) tech=str_bcf; tech_vi="StringEncoding + ControlFlowBreaking"; use_str=1; use_bcf=1;;
    5) tech=all3;    tech_vi="StringEncoding + CFF + BCF";    use_str=1; use_cff=1; use_bcf=1;;
    *) tech=str;     tech_vi="StringEncoding";                use_str=1;;
  esac
  [ $use_str = 1 ] && passes="$passes StringEncoding"
  [ $use_cff = 1 ] && passes="$passes ControlFlowFlattening"
  [ $use_bcf = 1 ] && passes="$passes BreakControlFlow"

  ask_path "Đường dẫn file .so muốn tạo ra (bản làm rối):" "$OUT_DIR/lib${stem}_${tech}.so"
  out="$REPLY_PATH"
  if [ -d "$out" ]; then
    out="${out%/}/lib${stem}_${tech}.so"
    echo "${Y}[!] Bạn nhập một thư mục, sẽ tạo file bên trong: $out${N}"
  fi
  case "$out" in *.so) ;; *) out="$out.so"; echo "${Y}[!] Thiếu đuôi .so, dùng: $out${N}";; esac
  mkdir -p "$(dirname "$out")"
  clean_out="$(dirname "$out")/lib${stem}_clean.so"

  # --- Sinh file cấu hình O-MVLL (tên KHÔNG được bắt đầu bằng dấu chấm) ---
  cfg="$OUT_DIR/omvll_cfg_$$.py"
  {
    echo "import omvll"
    echo "from functools import lru_cache"
    echo
    echo "class MyConfig(omvll.ObfuscationConfig):"
    if [ $use_str = 1 ]; then
      echo "    def obfuscate_string(self, module, func, string):"
      echo "        return $cond"
    fi
    if [ $use_cff = 1 ]; then
      echo "    def flatten_cfg(self, module, func):"
      echo "        return $cond"
    fi
    if [ $use_bcf = 1 ]; then
      echo "    def break_control_flow(self, module, func):"
      echo "        if $cond:"
      echo "            return omvll.BreakControlFlowOpt(True)"
      echo "        return None"
    fi
    echo
    echo "@lru_cache(maxsize=1)"
    echo "def omvll_get_config():"
    echo "    return MyConfig()"
  } > "$cfg"

  echo; echo "${B}>>> [1/2] Build bản SẠCH:${N} $clean_out"
  if ! o="$("$CLANG" --target="$TARGET" -shared -O2 -o "$clean_out" "$src" 2>&1)"; then
    echo "${R}[x] Build bản sạch lỗi:${N}"; echo "$o"; rm -f "$cfg"; ask_again && continue || break
  fi
  echo "    OK"

  # --- Kiểm tra tên hàm có thật trong bản sạch (O-MVLL so khớp ĐÚNG TÊN; sai tên -> bỏ qua im lặng) ---
  LLVM_NM="$(dirname "$CLANG")/llvm-nm"
  if [ -x "$LLVM_NM" ]; then
    funcs="$("$LLVM_NM" "$clean_out" 2>/dev/null | awk '$2=="T"{print $3}')"
    bad=""
    if [ $fn_all = 0 ]; then
      for x in $(printf '%s' "$fn" | tr ',' ' '); do
        printf '%s\n' "$funcs" | grep -qx "$x" || bad="$bad $x"
      done
    fi
    if [ -n "$bad" ]; then
      echo "${R}[x] Không có hàm:${bad} trong $src. O-MVLL sẽ bỏ qua im lặng.${N}"
      echo "    Các hàm có trong file: $(printf '%s ' $funcs)"
      rm -f "$cfg"; ask_again && continue || break
    fi
    [ $fn_all = 1 ] && fn_names="$funcs" || fn_names="$(printf '%s' "$fn" | tr ',' ' ')"
  fi

  echo "${B}>>> [2/2] Build bản LÀM RỐI ($tech_vi, hàm: $fn):${N} $out"
  if ! o="$(OMVLL_CONFIG="$cfg" OMVLL_PYTHONPATH="$OMVLL_PYLIB" "$CLANG" --target="$TARGET" -fpass-plugin="$OMVLL_PLUGIN" -shared -O2 -o "$out" "$src" 2>&1)"; then
    echo "${R}[x] Build bản làm rối lỗi:${N}"; echo "$o"; rm -f "$cfg"; ask_again && continue || break
  fi
  echo "    OK"
  rm -f "$cfg"

  echo
  echo "${B}===== SO SÁNH =====${N}"
  printf '  %-34s %8s bytes\n' "$(basename "$clean_out")" "$(wc -c < "$clean_out" | tr -d ' ')"
  printf '  %-34s %8s bytes\n' "$(basename "$out")"       "$(wc -c < "$out" | tr -d ' ')"
  echo "  sha256 sạch  : $(shasum -a 256 "$clean_out" | cut -c1-16)…"
  echo "  sha256 rối   : $(shasum -a 256 "$out" | cut -c1-16)…"

  echo
  echo "${B}===== PASS NÀO ĐƯỢC ÁP DỤNG (theo log O-MVLL) =====${N}"
  show_pass_status "$src" "$passes"
  if [ "$(shasum -a 256 < "$clean_out")" = "$(shasum -a 256 < "$out")" ]; then
    echo "  ${R}${B}[!] CẢNH BÁO: bản rối GIỐNG HỆT bản sạch -> O-MVLL KHÔNG làm gì cả.${N}"
    echo "      Kiểm tra tên hàm '$fn' (phân biệt hoa/thường)."
  fi
  if [ $use_bcf = 1 ] && [ -x "$LLVM_NM" ]; then
    for x in $fn_names; do
      if "$LLVM_NM" "$out" 2>/dev/null | grep -Eq " [tT] ${x}\.[0-9]+$"; then
        echo "  ${G}[OK]${N} Thấy symbol clone '${x}.N' -> ControlFlowBreaking đã tạo wrapper + clone."
      else
        echo "  ${R}${B}[!] Không thấy symbol clone '${x}.N' -> BCF có thể KHÔNG áp dụng lên '$x'.${N}"
      fi
    done
  fi
  if [ $use_str = 1 ]; then
    lits="$(mktemp -t lits)"; c_literals "$src" > "$lits"
    echo "  Chuỗi hằng trong mã nguồn còn thấy được bằng lệnh 'strings':"
    echo "     bản sạch : $(count_in_so "$clean_out" "$lits")"
    echo "     bản rối  : $(count_in_so "$out" "$lits")"
    rm -f "$lits"
  fi
  echo
  echo "${G}${B}==> XONG.${N} Cùng một file C, hai bản .so khác nhau."

  echo
  if [ $use_str = 1 ]; then
    read -r -p "Chạy detector StringEncoding trên bản rối? [Enter = có, n = không]: " a
    if [ "$a" != "n" ] && [ "$a" != "N" ]; then
      NO_PAUSE=1 bash "$DEMO_DIR/1_detector_stringencoding_omvll/detector_stringencoding.command" "$out"
    fi
  fi
  if [ $use_bcf = 1 ]; then
    read -r -p "Chạy detector ControlFlowBreaking trên bản rối? [Enter = có, n = không]: " a
    if [ "$a" != "n" ] && [ "$a" != "N" ]; then
      NO_PAUSE=1 bash "$DEMO_DIR/2_detector_bcf_omvll/detector_bcf.command" "$out"
    fi
  fi
  ask_again || break
done
pause_end
