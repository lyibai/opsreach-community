#!/usr/bin/env bash
# 构建受控端（Linux/Windows）与中继。首次会从官方源码编译 libaom / libvpx / libopus（约 10–20 分钟），之后直接复用 deps/
# 依赖：go gcc g++ cmake nasm make git g++-mingw-w64-x86-64-posix libx11-dev libxext-dev libxtst-dev libxfixes-dev libxdamage-dev libxrandr-dev
set -euo pipefail
cd "$(dirname "$0")"; ROOT=$PWD; V=$(cat VERSION); AOM=v3.14.1; VPX=v1.17.0; OPUS=v1.5.2; J=$(nproc)
opus() {
  [ -f deps/$1/lib/libopus.a ] && return
  mkdir -p deps/src; (cd deps/src; [ -d opus ] || git clone -q --depth 1 -b $OPUS https://github.com/xiph/opus opus; rm -rf bo-$1
  local T=""; [ $1 = windows ] && T="-DCMAKE_SYSTEM_NAME=Windows -DCMAKE_SYSTEM_PROCESSOR=x86_64 -DCMAKE_C_COMPILER=x86_64-w64-mingw32-gcc-posix -DOPUS_STACK_PROTECTOR=OFF -DOPUS_FORTIFY_SOURCE=OFF"
  cmake -S opus -B bo-$1 -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DOPUS_BUILD_PROGRAMS=OFF -DOPUS_BUILD_TESTING=OFF -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_POSITION_INDEPENDENT_CODE=ON $T -DCMAKE_INSTALL_PREFIX="$ROOT/deps/$1" >/dev/null
  make -C bo-$1 -j$J install >/dev/null)
}
deps() { # $1=linux|windows
  opus $1
  [ -f deps/$1/lib/libaom.a ] && [ -f deps/$1/lib/libvpx.a ] && return
  mkdir -p deps/src; cd deps/src
  [ -d aom ] || git clone -q --depth 1 -b $AOM https://aomedia.googlesource.com/aom aom
  [ -d vpx ] || git clone -q --depth 1 -b $VPX https://github.com/webmproject/libvpx vpx
  local T="" P=x86_64-linux-gcc X=""
  [ $1 = windows ] && { T="-DCMAKE_TOOLCHAIN_FILE=$PWD/aom/cmake/toolchains/x86_64-mingw-gcc.cmake"; P=x86_64-win64-gcc; X=x86_64-w64-mingw32-; }
  rm -rf ba-$1 bv-$1; mkdir bv-$1
  cmake -S aom -B ba-$1 -DCMAKE_BUILD_TYPE=Release -DCONFIG_AV1_DECODER=0 -DENABLE_TESTS=0 -DENABLE_EXAMPLES=0 -DENABLE_TOOLS=0 -DENABLE_DOCS=0 -DCONFIG_AV1_HIGHBITDEPTH=0 -DCONFIG_WEBM_IO=0 -DBUILD_SHARED_LIBS=0 $T -DCMAKE_INSTALL_PREFIX="$ROOT/deps/$1" >/dev/null
  make -C ba-$1 -j$J install >/dev/null
  (cd bv-$1 && CROSS=$X ../vpx/configure --target=$P --prefix="$ROOT/deps/$1" --disable-vp8 --disable-vp9-decoder --disable-examples --disable-tools --disable-docs --disable-unit-tests --enable-realtime-only --enable-static --disable-shared --disable-webm-io --enable-pic >/dev/null && make -j$J install >/dev/null)
  cd "$ROOT"
}
TARGETS=${*:-relay linux lite windows}; mkdir -p dist
for t in $TARGETS; do case $t in
  relay) (cd go && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w -X main.Version=$V" -o ../dist/relay-linux ./cmd/relay);;
  linux) deps linux; (cd go && CGO_ENABLED=1 go build -trimpath -ldflags "-s -w -X opsreach/internal/agent.Version=$V" -o ../dist/opsreach-agent-linux ./cmd/agent);;
  lite) for a in amd64:lite arm64:arm64; do (cd go && CGO_ENABLED=0 GOOS=linux GOARCH=${a%:*} go build -trimpath -ldflags "-s -w -X opsreach/internal/agent.Version=$V" -o ../dist/opsreach-agent-linux-${a#*:} ./cmd/agent); done;;
  windows) deps windows; (cd go && CGO_ENABLED=1 GOOS=windows GOARCH=amd64 CC=x86_64-w64-mingw32-gcc-posix CXX=x86_64-w64-mingw32-g++-posix go build -trimpath -ldflags "-s -w -X opsreach/internal/agent.Version=$V" -o ../dist/opsreach-agent.exe ./cmd/agent);;
  *) echo "未知目标 $t"; exit 1;; esac; done
(cd dist && sha256sum * > SHA256SUMS); ls -la dist
