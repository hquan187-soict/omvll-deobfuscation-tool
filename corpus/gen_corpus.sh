#!/usr/bin/env bash
export REPO="$(cd "$(dirname "$0")/.." && pwd)"   # goc repo (khong phu thuoc vi tri clone)
set -euo pipefail

# ================= Cấu hình =================
ROOT="$REPO/corpus"
NDK="$HOME/Library/Android/android-ndk-r29"
CLANG="$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin/clang"
OMVLL_DIR="$REPO/omvll"
OMVLL_PLUGIN="$OMVLL_DIR/omvll-ndk.dylib"
OMVLL_PYLIB="$OMVLL_DIR/Python-3.10.7/Lib"
TARGET="aarch64-linux-android24"
OPT="-O2"

SRC="$ROOT/src"; CFG="$ROOT/configs"; BUILD="$ROOT/build"; IR="$BUILD/ir"
mkdir -p "$SRC" "$CFG" "$BUILD" "$IR"

ALL_FUNCS=(check_password log_event classify_number sum_digits_checksum vending_fsm validate_license)
STR_FUNCS=(check_password log_event validate_license)

# ---- canary string (bash 3.2: dùng hàm thay associative array) ----
canary_of(){ case "$1" in
  check_password)    echo "S3cr3t_P@ss_2026";;
  log_event)         echo "[ERROR] ";;
  validate_license)  echo "HUST2026";;
esac; }

echo "===== [0] KIEM TRA TOOLCHAIN ====="
test -x "$CLANG"        || { echo "FATAL: khong thay clang NDK: $CLANG"; exit 1; }
test -f "$OMVLL_PLUGIN" || { echo "FATAL: khong thay omvll-ndk.dylib: $OMVLL_PLUGIN"; exit 1; }
test -d "$OMVLL_PYLIB"  || { echo "FATAL: khong thay OMVLL Python Lib: $OMVLL_PYLIB"; exit 1; }
"$CLANG" --version | head -1

# ================= [2] GHI 6 FILE NGUON .c =================
cat > "$SRC/check_password.c" <<'C_EOF'
#include <stdio.h>
#include <string.h>
int check_password(const char *input){
    const char *secret = "S3cr3t_P@ss_2026";
    if (strcmp(input, secret) == 0){ printf("Access granted\n"); return 1; }
    printf("Access denied\n");
    return 0;
}
C_EOF

cat > "$SRC/log_event.c" <<'C_EOF'
#include <stdio.h>
void log_event(int level, const char *msg){
    const char *tag;
    switch (level){
        case 0: tag = "[DEBUG] "; break;
        case 1: tag = "[INFO] ";  break;
        case 2: tag = "[WARN] ";  break;
        case 3: tag = "[ERROR] "; break;
        default: tag = "[?] ";    break;
    }
    printf("%s%s\n", tag, msg);
}
C_EOF

cat > "$SRC/classify_number.c" <<'C_EOF'
int classify_number(int n){
    int c = 0;
    if (n < 0)        c = 1;
    else if (n == 0)  c = 2;
    else              c = 3;
    if (n % 2 == 0)   c += 10;
    else              c += 20;
    if (n > 100 || n < -100) c += 100;
    return c;
}
C_EOF

cat > "$SRC/sum_digits_checksum.c" <<'C_EOF'
unsigned int sum_digits_checksum(const unsigned char *buf, int len){
    unsigned int acc = 0;
    for (int i = 0; i < len; i++){
        acc += buf[i];
        acc = (acc << 1) | (acc >> 31);
    }
    return acc ^ 0x5A5A5A5Au;
}
C_EOF

cat > "$SRC/vending_fsm.c" <<'C_EOF'
int vending_fsm(const int *events, int n){
    int state = 0;      /* 0=idle 1=coin 2=dispense */
    int credit = 0;
    for (int i = 0; i < n; i++){
        int e = events[i];
        switch (state){
            case 0:
                if (e == 1){ credit += 25; state = 1; }
                break;
            case 1:
                if (e == 1){ credit += 25; if (credit >= 50) state = 2; }
                else if (e == 2){ state = 0; credit = 0; }
                break;
            case 2:
                state = 0; credit = 0;
                break;
            default:
                state = 0;
                break;
        }
    }
    return state * 1000 + credit;
}
C_EOF

cat > "$SRC/validate_license.c" <<'C_EOF'
#include <stdio.h>
#include <string.h>
int validate_license(const char *key){
    const char *prefix = "LIC-";
    const char *vendor = "HUST2026";
    if (strncmp(key, prefix, 4) != 0){ printf("bad prefix\n");      return -1; }
    size_t L = strlen(key);
    if (L < 13){ printf("too short\n");                             return -2; }
    if (strstr(key, vendor) == 0){ printf("vendor mismatch\n");     return -3; }
    int sum = 0;
    for (size_t i = 0; i < L; i++) sum += (unsigned char)key[i];
    if (sum % 7 != 0){ printf("checksum fail\n");                   return -4; }
    printf("license ok\n");
    return 0;
}
C_EOF

# ================= [3] SINH 3 CONFIG _str =================
for fn in "${STR_FUNCS[@]}"; do
cat > "$CFG/${fn}_str.py" <<CFG_EOF
import omvll
from functools import lru_cache

class MyConfig(omvll.ObfuscationConfig):
    def obfuscate_string(self, module, func, string):
        if func.name == "${fn}":
            return True
        return False

@lru_cache(maxsize=1)
def omvll_get_config():
    return MyConfig()
CFG_EOF
done

# ================= [4] BUILD .so + EMIT IR =================
echo; echo "===== [4] BUILD clean (6) + str (3) + emit IR ====="
for fn in "${ALL_FUNCS[@]}"; do
    src="$SRC/$fn.c"
    # 4a. clean = ground truth
    "$CLANG" --target="$TARGET" -shared $OPT -o "$BUILD/lib${fn}_clean.so" "$src"
    echo "  [clean] lib${fn}_clean.so"
    # 4b. emit IR -O2 (khop voi .so)
    "$CLANG" --target="$TARGET" $OPT -S -emit-llvm -o "$IR/${fn}.O2.ll" "$src"
done

# 4c. ban -O0 cua check_password (de doi chieu truoc/sau mem2reg o luot sau)
"$CLANG" --target="$TARGET" -O0 -S -emit-llvm -o "$IR/check_password.O0.ll" "$SRC/check_password.c"

# 4d. str = StringEncoding (chi 3 ham co chuoi)
for fn in "${STR_FUNCS[@]}"; do
    OMVLL_CONFIG="$CFG/${fn}_str.py" OMVLL_PYTHONPATH="$OMVLL_PYLIB" \
    "$CLANG" --target="$TARGET" -fpass-plugin="$OMVLL_PLUGIN" -shared $OPT \
        -o "$BUILD/lib${fn}_str.so" "$SRC/$fn.c"
    echo "  [str]   lib${fn}_str.so"
done

# ================= [5] VERIFY =================
echo; echo "===== [5a] FILE .so (phai la ELF ARM aarch64) ====="
for f in "$BUILD"/*.so; do
    printf "  %-34s " "$(basename "$f")"
    if file "$f" | grep -q "ARM aarch64"; then echo "OK aarch64"; else echo "!! NOT aarch64"; fi
done

echo; echo "===== [5b] CANARY (clean phai CO, obf phai MAT) ====="
for fn in "${STR_FUNCS[@]}"; do
    key="$(canary_of "$fn")"
    c="$BUILD/lib${fn}_clean.so"; o="$BUILD/lib${fn}_str.so"
    if strings "$c" | grep -qF "$key"; then cc="CO"; else cc="mat(?)"; fi
    if strings "$o" | grep -qF "$key"; then oo="CON(!)"; else oo="mat(OK)"; fi
    printf "  %-22s clean=%-6s obf=%s\n" "$fn" "$cc" "$oo"
done

# ================= [6] SINH manifest.json =================
echo; echo "===== [6] SINH manifest.json ====="
python3 - <<'PYGEN_EOF'
import json, hashlib, os, datetime
ROOT = os.path.join(os.environ["REPO"], "corpus")
BUILD = os.path.join(ROOT, "build")

STR = {"check_password","log_event","validate_license"}
ALL = ["check_password","log_event","classify_number",
       "sum_digits_checksum","vending_fsm","validate_license"]

INTENDED = {
 "check_password":["StringEncoding"],
 "log_event":["StringEncoding"],
 "classify_number":["ControlFlowBreaking"],
 "sum_digits_checksum":["ControlFlowBreaking"],
 "vending_fsm":["ControlFlowFlattening"],
 "validate_license":["StringEncoding","ControlFlowBreaking"],
}
GT_STR = {
 "check_password":["S3cr3t_P@ss_2026","Access granted\n","Access denied\n"],
 "log_event":["[DEBUG] ","[INFO] ","[WARN] ","[ERROR] ","[?] ","%s%s\n"],
 "classify_number":[],
 "sum_digits_checksum":[],
 "vending_fsm":[],
 "validate_license":["LIC-","HUST2026","bad prefix\n","too short\n",
                     "vendor mismatch\n","checksum fail\n","license ok\n"],
}
GT_CF = {
 "check_password":{"source_decision_points":1,"has_loop":False},
 "log_event":{"source_decision_points":5,"has_loop":False},
 "classify_number":{"source_decision_points":4,"has_loop":False},
 "sum_digits_checksum":{"source_decision_points":1,"has_loop":True},
 "vending_fsm":{"source_decision_points":6,"has_loop":True},
 "validate_license":{"source_decision_points":4,"has_loop":True},
}
PLANNED = {
 "check_password":[], "log_event":[],
 "classify_number":[{"id":"classify_number_bcf","techniques":["ControlFlowBreaking"],"planned_stage":6}],
 "sum_digits_checksum":[{"id":"sum_digits_checksum_bcf","techniques":["ControlFlowBreaking"],"planned_stage":6}],
 "vending_fsm":[{"id":"vending_fsm_fla","techniques":["ControlFlowFlattening"],"planned_stage":9}],
 "validate_license":[
    {"id":"validate_license_bcf","techniques":["ControlFlowBreaking"],"planned_stage":6},
    {"id":"validate_license_combo","techniques":["StringEncoding","ControlFlowBreaking"],"planned_stage":9},
 ],
}
CF_NOTE = ("source_decision_points = so diem quyet dinh o MA NGUON; "
           "so/vi tri nhanh GIA chot o eval bang diff CFG clean-vs-obf.")

def sha256(p):
    h=hashlib.sha256()
    with open(p,"rb") as f:
        for b in iter(lambda:f.read(65536), b""): h.update(b)
    return h.hexdigest()

def variant(vid, soname, techs, cfg=None):
    sop = os.path.join(BUILD, soname)
    d = {"id":vid, "so":"build/"+soname, "techniques":techs}
    if cfg: d["config"]="configs/"+cfg
    if os.path.exists(sop):
        d["sha256"]=sha256(sop); d["size_bytes"]=os.path.getsize(sop)
    else:
        d["sha256"]=None; d["size_bytes"]=None; d["missing"]=True
    return d

functions=[]
for fn in ALL:
    vs=[variant(f"{fn}_clean", f"lib{fn}_clean.so", [])]
    if fn in STR:
        vs.append(variant(f"{fn}_str", f"lib{fn}_str.so", ["StringEncoding"], cfg=f"{fn}_str.py"))
    functions.append({
        "name":fn, "source":f"src/{fn}.c", "entry_symbol":fn,
        "intended_techniques":INTENDED[fn],
        "ground_truth":{"strings":GT_STR[fn],
                        "control_flow":dict(GT_CF[fn], note=CF_NOTE)},
        "variants":vs,
        "planned_variants":PLANNED[fn],
    })

manifest={
 "corpus_version":"1.0",
 "generated_at":datetime.datetime.now(datetime.timezone.utc).isoformat(),
 "scope_note":"Script chi sinh _clean va _str. Cac mau _bcf, _fla va _combo nam trong planned_variants.",
 "toolchain":{"ndk":"29.0.14206865","omvll":"1.9.1",
              "target":"aarch64-linux-android24","opt":"-O2",
              "clang":"NDK r29 clang-21 (ad-hoc signed)"},
 "functions":functions,
}
outp=os.path.join(ROOT,"manifest.json")
with open(outp,"w") as f: json.dump(manifest,f,indent=2,ensure_ascii=False)
print("  -> da ghi", outp)
nso=sum(1 for fn in functions for v in fn["variants"] if not v.get("missing"))
print("  -> tong variant .so da sinh:", nso)
PYGEN_EOF

# ================= TOM TAT =================
echo; echo "===== CAY THU MUC ====="
( cd "$ROOT" && find . -type f | sort )
echo; echo "===== IR FILES (so dong) ====="
for f in "$IR"/*.ll; do printf "  %-28s %s dong\n" "$(basename "$f")" "$(wc -l < "$f")"; done
echo; echo "===== MANIFEST.JSON ====="
cat "$ROOT/manifest.json"
echo; echo "===== DONE ====="
