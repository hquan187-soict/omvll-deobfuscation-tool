#!/bin/bash
NDK="$HOME/Library/Android/android-ndk-r29"
CLANG="$NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin/clang"
OMVLL="$HOME/odeob/omvll/omvll-ndk.dylib"
PYLIB="$HOME/odeob/omvll/Python-3.10.7/Lib"
S="$HOME/odeob/samples"
ENT="$HOME/odeob/omvll_entitlements.plist"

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

echo "===== (F) Build lai OBFUSCATE ====="
OMVLL_CONFIG="$S/omvll_config.py" OMVLL_PYTHONPATH="$PYLIB" \
"$CLANG" --target=aarch64-linux-android24 -fpass-plugin="$OMVLL" -shared -O2 \
  -o "$S/libcheck_obf.so" "$S/check_password.c" && echo "  OBF: OK" || echo "  OBF: FAIL"

echo "===== (G) Ket qua + so sanh ====="
file "$S/libcheck_obf.so" 2>/dev/null
echo "clean size:"; ls -l "$S/libcheck_clean.so" 2>/dev/null | awk '{print $5}'
echo "obf   size:"; ls -l "$S/libcheck_obf.so"   2>/dev/null | awk '{print $5}'
