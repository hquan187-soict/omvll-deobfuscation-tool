#!/bin/bash
# Sinh corpus du 7 to hop ky thuat (str, bcf, fla, str+bcf, str+fla, bcf+fla, str+bcf+fla)
# cho 3 ham co chuoi: validate_license, check_password, log_event.
set -euo pipefail
NDK="$HOME/Library/Android/android-ndk-r29"
CLANG="$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin/clang"
OMVLL="$HOME/odeob/omvll"
BASE="$HOME/odeob/corpus"
mkdir -p "$BASE/build/combo"
echo "[$(date -u +%FT%TZ)] O-MVLL 1.9.1, NDK r29, aarch64-linux-android24, -O2"
for fn in validate_license check_password log_event; do
  for tech in str bcf fla str,bcf str,fla bcf,fla str,bcf,fla; do
    tag="${tech//,/_}"
    out="$BASE/build/combo/lib${fn}__${tag}.so"
    OMVLL_CONFIG="$BASE/ghidra_scripts/omvll_generic_config.py" OMVLL_PYTHONPATH="$OMVLL/Python-3.10.7/Lib" \
    OMVLL_TECH="$tech" OMVLL_FUNCS="$fn" \
      "$CLANG" --target=aarch64-linux-android24 -fpass-plugin="$OMVLL/omvll-ndk.dylib" \
        -shared -O2 -o "$out" "$BASE/src/${fn}.c"
    echo "[$(date -u +%FT%TZ)] $fn tech=$tech -> $(basename "$out") sha256=$(shasum -a 256 "$out" | cut -c1-16) size=$(stat -f%z "$out")"
  done
done
