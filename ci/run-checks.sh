#!/bin/bash
# 清风VPN 检查：全量编译 + 单元测试 + detekt 静态检查 + 密钥扫描
# 本地与 GitHub Actions 共用。环境变量：
#   ANDROID_JAR  android.jar 路径（默认 $ANDROID_HOME/platforms/android-34/android.jar）
#   KOTLINC      kotlinc 路径（默认 PATH 中的 kotlinc）
set -euo pipefail
cd "$(dirname "$0")/.."
DEPS=.ci-deps
mkdir -p "$DEPS" build/ci
ANDROID_JAR="${ANDROID_JAR:-${ANDROID_HOME:-}/platforms/android-34/android.jar}"
KOTLINC="${KOTLINC:-kotlinc}"
[ -f "$ANDROID_JAR" ] || { echo "找不到 android.jar: $ANDROID_JAR"; exit 1; }

dl() { # url file
  if [ ! -s "$DEPS/$2" ]; then
    echo "下载 $2"
    curl -fL --retry 3 -o "$DEPS/$2.tmp" "$1" && mv "$DEPS/$2.tmp" "$DEPS/$2"
  fi
}
M=https://repo1.maven.org/maven2
dl $M/org/jetbrains/kotlin/kotlin-stdlib/2.0.20/kotlin-stdlib-2.0.20.jar kotlin-stdlib.jar
dl https://dl.google.com/android/repository/addons_list-5.xml /dev/null 2>/dev/null || true
dl https://maven.google.com/androidx/annotation/annotation/1.9.1/annotation-1.9.1.jar annotation.jar
dl $M/com/google/zxing/core/3.5.3/core-3.5.3.jar zxing.jar
dl $M/junit/junit/4.13.2/junit-4.13.2.jar junit.jar
dl $M/org/hamcrest/hamcrest-core/1.3/hamcrest-core-1.3.jar hamcrest.jar
dl $M/org/json/json/20240303/json-20240303.jar json.jar
dl $M/com/wireguard/android/tunnel/1.0.20250531/tunnel-1.0.20250531.aar tunnel.aar
# libbox：Leadaxe/sing-box-lx fork release（官方不发 aar），校验发布方 sha256
dl https://github.com/Leadaxe/sing-box-lx/releases/download/v1.14.9-lx.56/libbox-1.14.9-lx.56.aar libbox.aar
echo "a744b82774a5560f8f3556487f45bcff1ee5b64d898abaea1af3704781136538  $DEPS/libbox.aar" | sha256sum -c -

for aar in tunnel libbox; do
  if [ ! -f "$DEPS/$aar-classes.jar" ]; then
    unzip -qo "$DEPS/$aar.aar" classes.jar -d "$DEPS/$aar-extract"
    cp "$DEPS/$aar-extract/classes.jar" "$DEPS/$aar-classes.jar"
  fi
done

SRC=app/src/main/java/com/jianbin/vpn
echo "== 全量编译主源码 =="
"$KOTLINC" -cp "$ANDROID_JAR:$DEPS/tunnel-classes.jar:$DEPS/libbox-classes.jar:$DEPS/kotlin-stdlib.jar:$DEPS/annotation.jar:$DEPS/zxing.jar" \
  -d build/ci/classes "$SRC"/*.kt
echo "主源码编译 OK"

echo "== 单元测试 =="
# 纯逻辑子集 + CoreRuntime（心跳判断）；MainActivity/SingBoxService/Extras 依赖安卓运行时不进单测
"$KOTLINC" -cp "$ANDROID_JAR:$DEPS/json.jar:$DEPS/junit.jar:$DEPS/hamcrest.jar:$DEPS/kotlin-stdlib.jar:$DEPS/zxing.jar" \
  -d build/ci/test-classes \
  "$SRC/ConfigParser.kt" "$SRC/CoreRuntime.kt" "$SRC/Groups.kt" \
  "$SRC/Protocols.kt" "$SRC/Rules.kt" "$SRC/Speed.kt" "$SRC/Traffic.kt" "$SRC/SurgeConfig.kt" "$SRC/V40.kt" "$SRC/V41.kt" "$SRC/V45.kt" "$SRC/I18n.kt" \
  app/src/test/java/com/jianbin/vpn/*.kt
TEST_CLASSES=$(cd app/src/test/java && grep -rl "class .*Test" com/jianbin/vpn/*.kt \
  | sed 's|/|.|g;s|\.kt$||' | sort)
echo "测试类: $TEST_CLASSES"
# json.jar 必须在 android.jar 前，否则 org.json 桩类遮蔽真实现
java -cp "build/ci/test-classes:$DEPS/json.jar:$ANDROID_JAR:$DEPS/junit.jar:$DEPS/hamcrest.jar:$DEPS/kotlin-stdlib.jar:$DEPS/zxing.jar" \
  org.junit.runner.JUnitCore $TEST_CLASSES

echo "== detekt 静态检查（baseline 存量豁免，新问题拦截） =="
dl https://github.com/detekt/detekt/releases/download/v1.23.7/detekt-cli-1.23.7.zip detekt.zip
if [ ! -f "$DEPS/detekt-cli-1.23.7/lib/detekt-cli-1.23.7-all.jar" ]; then
  unzip -qo "$DEPS/detekt.zip" -d "$DEPS"
fi
java -jar "$DEPS/detekt-cli-1.23.7/lib/detekt-cli-1.23.7-all.jar" \
  --input app/src/main/java \
  --baseline config/detekt-baseline.xml \
  --report txt:build/ci/detekt-report.txt
echo "detekt OK（无 baseline 外新问题）"

echo "== 密钥/节点扫描 =="
if grep -rniE "ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|BEGIN (RSA |EC )?PRIVATE KEY|yuetong\.online" \
    app/src/main/java app/src/test/java README.md 2>/dev/null; then
  echo "发现疑似密钥/节点信息，拦截"; exit 1
fi
echo "扫描干净"
echo "== 版本号单点校验 =="
VNAME=$(grep -o 'const val NAME = "[^"]*"' app/src/main/java/com/jianbin/vpn/CoreRuntime.kt | cut -d'"' -f2)
grep -q "NexaVPN/$VNAME" app/src/main/java/com/jianbin/vpn/CoreRuntime.kt || { echo "UA与版本号不一致"; exit 1; }
if grep -rn "NexaVPN/[0-9]" app/src/main/java --include='*.kt' | grep -v CoreRuntime; then
  echo "UA硬编码版本号（应走 AppVersion.UA）"; exit 1
fi
grep -q "v$VNAME" README.md || { echo "README版本号不一致"; exit 1; }
echo "版本号 v$VNAME 一致"

echo "== 打包冒烟（aar 结构） =="
python3 - <<'PYEOF'
import zipfile
t = zipfile.ZipFile('.ci-deps/tunnel.aar').namelist()
for abi in ('arm64-v8a', 'armeabi-v7a', 'x86_64', 'x86'):
    for so in ('libwg-go.so', 'libwg.so', 'libwg-quick.so'):
        assert f'jni/{abi}/{so}' in t, f'tunnel {abi}/{so} missing'
b = zipfile.ZipFile('.ci-deps/libbox.aar').namelist()
assert 'jni/arm64-v8a/libbox.so' in b, 'libbox arm64 missing'
assert not any('libgojni' in n for n in t + b), 'libgojni must not exist'
print('aar packaging smoke OK')
PYEOF
echo "全部检查通过"
