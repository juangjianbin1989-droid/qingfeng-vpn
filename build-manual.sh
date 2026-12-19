#!/bin/bash
set -e
export JAVA_HOME=$HOME/workspace/tools/android/jdk-17.0.21.1+2
export PATH=$JAVA_HOME/bin:$PATH
SDK=$HOME/workspace/tools/android/sdk
BT=$SDK/build-tools/35.0.0
DEPS=$HOME/workspace/tools/android/deps
KOTLINC=$HOME/workspace/tools/android/kotlinc/bin/kotlinc
cd $HOME/workspace/vpn-app
# 版本号单点：CoreRuntime.kt AppVersion
VERSION_NAME=$(grep -o 'const val NAME = "[^"]*"' app/src/main/java/com/jianbin/vpn/CoreRuntime.kt | cut -d'"' -f2)
VERSION_CODE=$(grep -o 'const val CODE = [0-9]*' app/src/main/java/com/jianbin/vpn/CoreRuntime.kt | grep -o '[0-9]*')
echo "版本 v$VERSION_NAME ($VERSION_CODE)"
rm -rf build && mkdir -p build/classes build/dex build/apk/lib
# extract tunnel aar
mkdir -p build/tunnel && cd build/tunnel && unzip -qo $DEPS/tunnel-1.0.20250531.aar && cd ../..
mkdir -p build/libbox && cd build/libbox && unzip -qo $DEPS/libbox-1.14.9-lx.56.aar && cd ../..
# 注意：禁止再引入第二个 gomobile 核心（如 libv2ray/Xray）。两个核心共用 go.Seq 类，
# Seq 静态初始化只 loadLibrary 一个 native 库，另一个核心的 JNI 永不注册、起不来（v2.4 真机故障根因）。
# resources + manifest
$BT/aapt2 compile --dir app/src/main/res -o build/res.zip
$BT/aapt2 link -o build/apk/base.apk -I $SDK/platforms/android-34/android.jar --manifest app/src/main/AndroidManifest.xml --min-sdk-version 26 --target-sdk-version 34 --version-code $VERSION_CODE --version-name $VERSION_NAME build/res.zip
# compile kotlin
$KOTLINC -cp $SDK/platforms/android-34/android.jar:build/tunnel/classes.jar:build/libbox/classes.jar:$DEPS/kotlin-stdlib-2.0.20.jar:$DEPS/annotation-1.9.1.jar:$DEPS/zxing-core-3.5.3.jar -d build/classes app/src/main/java/com/jianbin/vpn/*.kt
# dex
$BT/d8 --lib $SDK/platforms/android-34/android.jar --output build/dex build/classes/com/jianbin/vpn/*.class build/tunnel/classes.jar build/libbox/classes.jar $DEPS/kotlin-stdlib-2.0.20.jar $DEPS/annotation-1.9.1.jar $DEPS/zxing-core-3.5.3.jar
# package
cd build/apk && unzip -qo base.apk && rm base.apk
cp ../dex/classes*.dex .
# 分包：ABI_FILTER=arm64 主包；=armeabi-v7a 老机32位包（荣耀5X等，libbox必须带v7a否则核心加载不了无限连接中）；默认 universal
ABI_FILTER=${ABI_FILTER:-universal}
if [ "$ABI_FILTER" = "armeabi-v7a" ]; then
  mkdir -p lib/armeabi-v7a
  cp ../tunnel/jni/armeabi-v7a/*.so lib/armeabi-v7a/
  cp ../libbox/jni/armeabi-v7a/*.so lib/armeabi-v7a/
else
  mkdir -p lib/arm64-v8a
  cp ../tunnel/jni/arm64-v8a/*.so lib/arm64-v8a/ 2>/dev/null || true
  cp ../libbox/jni/arm64-v8a/*.so lib/arm64-v8a/ 2>/dev/null || true
  if [ "$ABI_FILTER" != "arm64" ]; then
    mkdir -p lib/armeabi-v7a lib/x86_64 lib/x86
    cp ../tunnel/jni/armeabi-v7a/*.so lib/armeabi-v7a/ 2>/dev/null || true
    cp ../libbox/jni/armeabi-v7a/*.so lib/armeabi-v7a/ 2>/dev/null || true
    cp ../tunnel/jni/x86_64/*.so lib/x86_64/ 2>/dev/null || true
    cp ../tunnel/jni/x86/*.so lib/x86/ 2>/dev/null || true
  fi
fi
mkdir -p assets
cp -r ../../app/src/main/assets/* assets/ 2>/dev/null || true
# resources.arsc 必须不压缩存储：targetSdk>=30 在 Android 11+ 上压缩的 resources.arsc 会安装失败
# (INSTALL_PARSE_FAILED_RESOURCES_ARSC_COMPRESSED / 安装包异常)
zip -q -0 ../unsigned.apk resources.arsc
zip -qr ../unsigned.apk . -x "*.DS_Store" -x "resources.arsc"
cd ../..
$BT/zipalign -f -p 4 build/unsigned.apk build/aligned.apk
if [ ! -f debug.keystore ]; then
  keytool -genkeypair -keystore debug.keystore -alias debug -keyalg RSA -keysize 2048 -validity 10000 -storepass android -keypass android -dname "CN=QingFeng Debug" >/dev/null 2>&1
fi
$BT/apksigner sign --v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled true --ks debug.keystore --ks-pass pass:android --key-pass pass:android --out QingFengVPN-debug.apk build/aligned.apk
$BT/apksigner verify -v --min-sdk-version 23 --print-certs QingFengVPN-debug.apk | head -6
$BT/zipalign -c -p 4 QingFengVPN-debug.apk && echo "zipalign OK"
python3 -c "import zipfile;z=zipfile.ZipFile('QingFengVPN-debug.apk');i=[x for x in z.infolist() if x.filename=='resources.arsc'][0];assert i.compress_type==0,'resources.arsc compressed!';print('resources.arsc stored OK')"
python3 - <<'PYEOF'
import zipfile
z = zipfile.ZipFile('QingFengVPN-debug.apk')
names = z.namelist()
assert not any('libgojni' in n for n in names), 'libgojni (Xray) must not be packaged: gomobile go.Seq conflict'
assert any(n.endswith('libbox.so') for n in names), 'libbox.so missing'
import os
abis = {'arm64':('arm64-v8a',),'armeabi-v7a':('armeabi-v7a',)}.get(os.environ.get('ABI_FILTER'), ('arm64-v8a', 'armeabi-v7a', 'x86_64', 'x86'))
for abi in abis:
    for so in ('libwg-go.so', 'libwg.so', 'libwg-quick.so'):
        assert f'lib/{abi}/{so}' in names, f'tunnel {abi}/{so} missing'
print(f'tunnel so ({len(abis)} ABI x 3) OK')
assert 'assets/rulesets/geosite-cn.srs' in names and 'assets/rulesets/geoip-cn.srs' in names, 'local rule sets missing'
print('single-core (sing-box) packaging OK')
PYEOF
ls -lh QingFengVPN-debug.apk
