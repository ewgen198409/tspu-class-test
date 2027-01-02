#!/bin/bash
# build_x86_64.sh — сборка полнофункционального пакета 3.3 для OpenWrt x86_64
# (ipk для 23.05/24.x + apk для 25.x, со статическими ELF utlscurl/ytsniff amd64).
# Требует: Go >= 1.24 (GOTOOLCHAIN=go1.24.7), python3, apk-tools 3.x, upx (опц.).
set -u
cd "$(dirname "$0")" || { echo "ERROR: cd failed"; exit 1; }

export GOTOOLCHAIN=go1.24.7
export CGO_ENABLED=0 GOOS=linux GOARCH=amd64

echo "=== 1. Go-бинарики (linux/amd64, static) ==="
(cd tools/utlscurl && go build -trimpath -ldflags='-s -w' -o ../../src/usr/bin/utlscurl .) || exit 1
(cd tools/ytsniff && go build -trimpath -ldflags='-s -w' -o ../../src/usr/bin/ytsniff .) || exit 1
if command -v upx >/dev/null 2>&1; then
  upx --best --lzma src/usr/bin/utlscurl src/usr/bin/ytsniff >/dev/null || exit 1
fi
chmod 755 src/usr/bin/utlscurl src/usr/bin/ytsniff
file src/usr/bin/utlscurl src/usr/bin/ytsniff | grep -q 'x86-64' || { echo "ERROR: не x86-64 ELF"; exit 1; }

echo "=== 2. ipk (opkg) ==="
TSPU_IPK_ARCH=x86_64 python3 build.py > /tmp/tspu_build_x86_64.log 2>&1
RC=$?
# EXIT=2 допустим только если единственное предупреждение — «apk не собран»
# (build.py не вызывает apk-tools напрямую на чистом Linux, без WSL).
if [ "$RC" -ne 0 ]; then
  if [ "$RC" -eq 2 ] && [ "$(grep -c '^  \[!\] ' /tmp/tspu_build_x86_64.log)" -eq 1 ] \
     && grep -q 'apk не собран на этой машине' /tmp/tspu_build_x86_64.log; then
    echo "ipk: EXIT=2 (только уведомление об отдельной apk-сборке)"
  else
    echo "ERROR: build.py EXIT=$RC"; tail -20 /tmp/tspu_build_x86_64.log; exit 1
  fi
fi
[ -f dist/luci-app-tspu-test_3.3_x86_64.ipk ] || { echo "ERROR: ipk не создан"; exit 1; }

echo "=== 3. apk (apk-tools 3) ==="
command -v apk >/dev/null 2>&1 || { echo "ERROR: нет apk-tools 3.x"; exit 1; }
rm -rf apk-data && cp -a src apk-data
ARCH=x86_64 bash build_apk.sh apk-data dist > /tmp/tspu_build_x86_64_apk.log 2>&1 || {
  echo "ERROR: build_apk.sh"; tail -20 /tmp/tspu_build_x86_64_apk.log; exit 1;
}
[ -f dist/luci-app-tspu-test-3.3.apk ] || { echo "ERROR: apk не создан"; exit 1; }
mv -f dist/luci-app-tspu-test-3.3.apk dist/luci-app-tspu-test_3.3_x86_64.apk

echo "=== 4. SHA256SUMS.txt ==="
: > SHA256SUMS.txt
for f in dist/luci-app-tspu-test_3.3_x86_64.ipk dist/luci-app-tspu-test_3.3_x86_64.apk; do
  sha256sum "$f" | sed 's|dist/||' >> SHA256SUMS.txt
done
cat SHA256SUMS.txt
echo "=== ГОТОВО ==="
ls -lh dist/luci-app-tspu-test_3.3_x86_64.*
