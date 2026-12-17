#!/bin/bash
# sign_build.sh --- (chay 1 lan khi cai dat) ky ad-hoc clang NDK voi entitlement disable-library-validation
# de clang nap duoc plugin omvll-ndk.dylib tren macOS, roi build thu 1 mau bang odeob.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NDK="${ODEOB_NDK:-$HOME/Library/Android/android-ndk-r29}"
CLANG="$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin/clang"
OMVLL="${ODEOB_OMVLL:-$ROOT/omvll}/omvll-ndk.dylib"
ENT="$ROOT/setup/omvll_entitlements.plist"

echo "===== (A) Tao entitlements ====="
cat > "$ENT" << 'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.cs.disable-library-validation</key>
    <true/>
    <key>com.apple.security.cs.allow-unsigned-executable-memory</key>
    <true/>
    <key>com.apple.security.cs.allow-dyld-environment-variables</key>
    <true/>
    <key>com.apple.security.cs.allow-jit</key>
    <true/>
    <key>com.apple.security.cs.disable-executable-page-protection</key>
    <true/>
</dict>
</plist>
EOF

echo "===== (B) Resolve clang that su ====="
REAL_CLANG=$(python3 -c "import os;print(os.path.realpath('$CLANG'))")
echo "real clang = $REAL_CLANG"; ls -l "$CLANG"

echo "===== (C) Ad-hoc re-sign clang (+ disable-library-validation) ====="
codesign --force --options runtime -s - --entitlements "$ENT" "$REAL_CLANG" && echo "sign clang: OK" || echo "sign clang: FAIL"

echo "===== (D) Ad-hoc re-sign omvll-ndk.dylib ====="
codesign --force -s - "$OMVLL" && echo "sign dylib: OK" || echo "sign dylib: FAIL"

echo "===== (E) Verify ====="
codesign -dvvv "$REAL_CLANG" 2>&1 | grep -iE "Signature=|flags="
echo "entitlement check:"; codesign -d --entitlements :- "$REAL_CLANG" 2>/dev/null | grep -i "disable-library-validation" && echo "  -> entitlement DA GAN" || echo "  -> entitlement CHUA thay"

echo "===== (F) Build thu bang odeob ====="
"$ROOT/odeob" obfuscate "$ROOT/corpus/src/check_password.c" -o "${TMPDIR:-/tmp}/libcheck_obf_test.so" --str && echo "  OBF: OK" || echo "  OBF: FAIL"
