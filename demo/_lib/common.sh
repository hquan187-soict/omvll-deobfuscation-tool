#!/bin/bash
# _lib/common.sh -- hàm dùng chung cho các launcher (được "source", không chạy trực tiếp)

LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEMO_DIR="$(cd "$LIB_DIR/.." && pwd)"
ROOT="${ODEOB_ROOT:-$(cd "$DEMO_DIR/.." && pwd)}"      # goc repo
CORPUS="$ROOT/corpus"
SCRIPTS="$ROOT/tool"          # ma nguon cong cu
EVAL="$ROOT/eval"             # script danh gia
SAMPLES="$DEMO_DIR/samples"
OUT_DIR="$DEMO_DIR/output"
PY="${PY:-$ROOT/venv/bin/python}"

export GHIDRA_INSTALL_DIR="${GHIDRA_INSTALL_DIR:-/opt/homebrew/opt/ghidra/libexec}"
if [ -z "${JAVA_HOME:-}" ] && [ -x /usr/libexec/java_home ]; then
  export JAVA_HOME="$(/usr/libexec/java_home 2>/dev/null)"
fi

NDK="${NDK:-$HOME/Library/Android/android-ndk-r29}"
CLANG="$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin/clang"
OMVLL_PLUGIN="$ROOT/omvll/omvll-ndk.dylib"
OMVLL_PYLIB="$ROOT/omvll/Python-3.10.7/Lib"
TARGET="aarch64-linux-android24"

mkdir -p "$OUT_DIR"

if [ -t 1 ]; then
  B=$'\033[1m'; G=$'\033[32m'; R=$'\033[31m'; Y=$'\033[33m'; C=$'\033[36m'; N=$'\033[0m'
else
  B=; G=; R=; Y=; C=; N=
fi

banner() {
  clear 2>/dev/null || true
  echo "${B}${C}============================================================${N}"
  echo "${B}  $1${N}"
  if [ -n "${2:-}" ]; then echo "  $2"; fi
  echo "${B}${C}============================================================${N}"
}

# Làm sạch đường dẫn khi kéo-thả vào Terminal: bỏ khoảng trắng thừa, dấu nháy, dấu \ , mở rộng ~
clean_path() {
  local p="$1"
  p="$(printf '%s' "$p" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
  case "$p" in
    \'*\') p="${p#\'}"; p="${p%\'}";;
    \"*\") p="${p#\"}"; p="${p%\"}";;
  esac
  p="$(printf '%s' "$p" | sed -e 's/\\\(.\)/\1/g')"
  case "$p" in
    "~"*) p="$HOME${p#\~}";;
  esac
  printf '%s' "$p"
}

# ask_path "<câu hỏi>" "<mặc định>"  -> kết quả nằm trong biến REPLY_PATH
ask_path() {
  local label="$1" def="$2" raw
  echo
  echo "${B}$label${N}"
  if [ -n "$def" ]; then echo "  (chỉ cần nhấn Enter = dùng mặc định: ${def#$ROOT/})"; fi
  printf "  > "
  IFS= read -r -e raw
  if [ -z "$(printf '%s' "$raw" | tr -d '[:space:]')" ]; then
    REPLY_PATH="$def"
  else
    REPLY_PATH="$(clean_path "$raw")"
  fi
}

valid_so() {
  if [ ! -f "$1" ]; then echo "${R}[x] Không thấy file: $1${N}"; return 1; fi
  if ! file "$1" | grep -q "ELF 64-bit.*ARM aarch64"; then
    echo "${Y}[!] Đây không phải file .so ARM64 (Android): $1${N}"; return 1
  fi
  return 0
}

check_ghidra_env() {
  local bad=0
  if [ ! -x "$PY" ]; then echo "${R}[x] Không thấy Python venv: $PY${N}"; bad=1; fi
  if [ ! -d "$GHIDRA_INSTALL_DIR" ]; then echo "${R}[x] Không thấy Ghidra: $GHIDRA_INSTALL_DIR${N}"; bad=1; fi
  if [ ! -d "$SCRIPTS" ]; then echo "${R}[x] Không thấy thư mục tool: $SCRIPTS${N}"; bad=1; fi
  if [ "$bad" -ne 0 ]; then echo "  -> Chạy 0_kiem_tra_moi_truong để xem chi tiết."; return 1; fi
  return 0
}

check_obf_env() {
  local bad=0
  if [ ! -x "$CLANG" ]; then echo "${R}[x] Không thấy clang của NDK r29: $CLANG${N}"; bad=1; fi
  if [ ! -f "$OMVLL_PLUGIN" ]; then echo "${R}[x] Không thấy plugin O-MVLL: $OMVLL_PLUGIN${N}"; bad=1; fi
  if [ ! -d "$OMVLL_PYLIB" ]; then echo "${R}[x] Không thấy Python Lib của O-MVLL: $OMVLL_PYLIB${N}"; bad=1; fi
  if ! /usr/bin/pgrep -q oahd 2>/dev/null; then
    echo "${Y}[!] Rosetta chưa chạy (plugin O-MVLL là x86_64). Nếu build lỗi, cài: softwareupdate --install-rosetta --agree-to-license${N}"
  fi
  if [ "$bad" -ne 0 ]; then echo "  -> Chạy 0_kiem_tra_moi_truong để xem chi tiết."; return 1; fi
  return 0
}

pause_end() {
  if [ -z "${NO_PAUSE:-}" ]; then echo; read -r -p "Nhấn Enter để đóng... " _; fi
}

ask_again() {
  local a
  echo
  read -r -p "${B}Chạy tiếp với file khác?${N} [Enter = có, q = thoát]: " a
  [ "$a" != "q" ] && [ "$a" != "Q" ]
}

# in ra các chuỗi hằng (>= 4 ký tự) trong file .c
c_literals() {
  grep -o '"[^"]*"' "$1" | sed -e 's/^"//' -e 's/"$//' | while IFS= read -r s; do
    s="${s%%\\*}"
    if [ "${#s}" -ge 4 ]; then printf '%s\n' "$s"; fi
  done | sort -u
}

# đếm bao nhiêu chuỗi trong danh sách còn thấy được bằng lệnh `strings` trong file .so -> "x/y"
count_in_so() {
  local so="$1" lits="$2" n=0 t=0 s st
  st="$(strings -a "$so")"
  while IFS= read -r s; do
    [ -z "$s" ] && continue
    t=$((t+1))
    if printf '%s\n' "$st" | grep -qF -- "$s"; then n=$((n+1)); fi
  done < "$lits"
  echo "$n/$t"
}
