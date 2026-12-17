#!/bin/bash
# Thử nghiệm: vì sao O-MVLL BreakControlFlow bỏ qua một số hàm? (cô lập từng yếu tố)
DEMO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
ROOT="$(cd "$DEMO_DIR/.." && pwd)"
NDK="${NDK:-$HOME/Library/Android/android-ndk-r29}"
BIN="$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin"
CLANG="$BIN/clang"; NM="$BIN/llvm-nm"
PLUGIN="$ROOT/omvll/omvll-ndk.dylib"; PYLIB="$ROOT/omvll/Python-3.10.7/Lib"
W="$(mktemp -d /tmp/bcfprobe.XXXXXX)"; cd "$W"

cat > pure.c <<'C'
int f_pure(int n){ int c=0; if(n<0)c=1; else if(n==0)c=2; else c=3; return c+(n%2?20:10); }
C
cat > callext.c <<'C'
#include <string.h>
int f_strcmp(const char *a){ if (strcmp(a, "abc") == 0) return 1; return 0; }
C
cat > callprint.c <<'C'
#include <stdio.h>
int f_print(int n){ if (n > 5) { printf("big\n"); return 1; } printf("small\n"); return 0; }
C
cat > orig.c <<'C'
#include <stdio.h>
#include <string.h>
int f_orig(const char *input){
    const char *secret = "S3cr3t_P@ss_2026";
    if (strcmp(input, secret) == 0){ printf("Access granted\n"); return 1; }
    printf("Access denied\n");
    return 0;
}
C

for t in pure:f_pure callext:f_strcmp callprint:f_print orig:f_orig; do
  src="${t%%:*}.c"; fn="${t##*:}"
  cat > "cfg_${t%%:*}.py" <<PY
import omvll
from functools import lru_cache
class MyConfig(omvll.ObfuscationConfig):
    def break_control_flow(self, module, func):
        if func.name == "$fn":
            return omvll.BreakControlFlowOpt(True)
        return None
@lru_cache(maxsize=1)
def omvll_get_config():
    return MyConfig()
PY
  OMVLL_CONFIG="$W/cfg_${t%%:*}.py" OMVLL_PYTHONPATH="$PYLIB" "$CLANG" --target=aarch64-linux-android24 -fpass-plugin="$PLUGIN" -shared -O2 -o "lib${t%%:*}.so" "$src" >/dev/null 2>"err_${t%%:*}.txt"
  if [ -f "lib${t%%:*}.so" ]; then
    n="$("$NM" "lib${t%%:*}.so" | grep -Ec " [tT] ${fn}\.[0-9]+$")"
    echo "[$fn] build OK | clone symbol ${fn}.N: $n  (1 = BCF ap dung, 0 = bi bo qua)"
  else
    echo "[$fn] build LOI:"; head -3 "err_${t%%:*}.txt"
  fi
done
echo; echo "Log O-MVLL (dong BreakControlFlow):"
for f in "$W"/omvll-logs/omvll-module-logs/aarch64/*.log; do [ -f "$f" ] && { echo "--- $(basename "$f")"; grep BreakControlFlow "$f"; }; done
echo; echo "Thu muc tam: $W"
