#!/bin/bash
# 重新生成 server/app/static/vendor/swdec.{js,wasm}。产物已入库，平时不用运行；需要 emscripten、meson、ninja。
# 用法：tools/swdec/build.sh <空的工作目录>
set -euo pipefail
R=$(cd "$(dirname "$0")/../.." && pwd); mkdir -p "$1"; W=$(cd "$1" && pwd); cd "$W"
V=1.5.1; SUM=401813f1f89fa8fd4295805aa5284d9aed9bc7fc1fdbe554af4292f64cbabe21; F='-O3 -msimd128'
[ -f d.txz ] || curl -sfL "https://downloads.videolan.org/pub/videolan/dav1d/$V/dav1d-$V.tar.xz" -o d.txz
echo "$SUM  d.txz" | sha256sum -c; tar xf d.txz
printf "[binaries]\nc='emcc'\nar='emar'\nstrip='true'\n[host_machine]\nsystem='emscripten'\ncpu_family='wasm32'\ncpu='wasm32'\nendian='little'\n" > cross.txt
[ -d av ] || meson setup av "dav1d-$V" --cross-file cross.txt --default-library=static --buildtype=release -Dbitdepths=8 -Denable_asm=false -Denable_tools=false -Denable_tests=false -Dlogging=false -Dc_args="$F"
ninja -C av
mkdir -p vp && cd vp
[ -f Makefile ] || CC=emcc CXX=em++ AR=emar LD=emcc NM=emnm STRIP=true "$R/deps/src/vpx/configure" --target=generic-gnu --disable-examples --disable-tools --disable-docs --disable-unit-tests --disable-vp8 --disable-vp9-encoder --enable-vp9-decoder --disable-multithread --disable-webm-io --disable-libyuv --disable-runtime-cpu-detect --extra-cflags="$F"
make -j"$(nproc)" libvpx.a; cd ..
emcc $F -o swdec.js "$R/tools/swdec/swdec.c" -Idav1d-$V/include -Iav/include/dav1d -Iav/include -I"$R/deps/src/vpx" av/src/libdav1d.a vp/libvpx.a \
  -sMODULARIZE=1 -sEXPORT_NAME=SwDec -sENVIRONMENT=web -sALLOW_MEMORY_GROWTH=1 -sMAXIMUM_MEMORY=1GB -sFILESYSTEM=0 -sEXPORTED_RUNTIME_METHODS=[] --closure 0
cp swdec.js swdec.wasm "$R/server/app/static/vendor/"
