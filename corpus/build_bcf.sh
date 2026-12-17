#!/bin/bash
REPO="$(cd "$(dirname "$0")/.." && pwd)"   # goc repo (khong phu thuoc vi tri clone)
set -euo pipefail

# ── Toolchain (from gen_corpus.sh) ──
NDK="$HOME/Library/Android/android-ndk-r29"
CLANG="$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin/clang"
OMVLL_DIR="$REPO/omvll"
OMVLL_PLUGIN="$OMVLL_DIR/omvll-ndk.dylib"
OMVLL_PYLIB="$OMVLL_DIR/Python-3.10.7/Lib"
TARGET="aarch64-linux-android24"
OPT="-O2"

# ── Paths ──
BASE="$REPO/corpus"
SRC="$BASE/src"
CFG="$BASE/configs"
BUILD="$BASE/build"

echo "=== Building 3 BCF variants with O-MVLL 1.9.1 ==="

for pair in \
  "classify_number:classify_number_bcf" \
  "sum_digits_checksum:sum_digits_checksum_bcf" \
  "validate_license:validate_license_bcf"
do
  fn="${pair%%:*}"
  out="${pair##*:}"
  echo ""
  echo "--- Building lib${out}.so from ${fn}.c ---"
  OMVLL_CONFIG="$CFG/${out}.py" OMVLL_PYTHONPATH="$OMVLL_PYLIB" \
    "$CLANG" --target="$TARGET" -fpass-plugin="$OMVLL_PLUGIN" -shared $OPT \
      -o "$BUILD/lib${out}.so" "$SRC/${fn}.c"
  echo "  OK: $(file "$BUILD/lib${out}.so")"
done

echo ""
echo "=== Done. Verifying all 3 BCF .so files ==="
ls -la "$BUILD"/lib*_bcf.so
echo ""
echo "=== file output ==="
file "$BUILD"/lib*_bcf.so
