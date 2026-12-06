#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

NDK_DIR="${NDK_DIR:-/home/dwiprdn/.gemini/antigravity-cli/brain/d13a77ce-bbce-4652-984e-30e29680583c/scratch/ndk/android-ndk-r27c}"
if [[ ! -d "$NDK_DIR" ]]; then
    echo "ERROR: Android NDK not found at $NDK_DIR. Set NDK_DIR=/path/to/android-ndk-r27c" >&2
    exit 1
fi

BINDER_NDK="${BINDER_NDK:-/home/dwiprdn/Downloads/MIO-KITCHEN-4.2.1-linux/modified_cos/system/system/lib64/libbinder_ndk.so}"
if [[ ! -f "$BINDER_NDK" ]]; then
    echo "ERROR: System libbinder_ndk.so not found at $BINDER_NDK" >&2
    echo "Pull it from a device/ROM image: adb pull /system/lib64/libbinder_ndk.so && export BINDER_NDK=./libbinder_ndk.so" >&2
    exit 1
fi

TOOLCHAIN="$NDK_DIR/toolchains/llvm/prebuilt/linux-x86_64/bin"
CXX="$TOOLCHAIN/aarch64-linux-android31-clang++"
STRIP="$TOOLCHAIN/llvm-strip"
READELF="$TOOLCHAIN/llvm-readelf"

OUT_BIN="$SCRIPT_DIR/vendor/odm/bin/hw/vendor.oplus.hardware.cryptoeng@1.0-service"
mkdir -p "$(dirname "$OUT_BIN")"

"$CXX" \
    -O2 -std=c++20 \
    -Wall -Wextra \
    -fPIE -pie \
    -static-libstdc++ \
    -Wl,--allow-shlib-undefined \
    -I"$SCRIPT_DIR/src" \
    "$SCRIPT_DIR/src/cryptoeng_bridge.cpp" \
    "$BINDER_NDK" \
    -llog -pthread \
    -o "$OUT_BIN"

"$STRIP" --strip-unneeded "$OUT_BIN"

if "$READELF" -d "$OUT_BIN" | grep -q 'libc++_shared'; then
    echo "ERROR: $OUT_BIN unexpectedly links against libc++_shared.so" >&2
    exit 1
fi

echo "Built cleanly (no libc++_shared.so): $OUT_BIN ($(stat -c%s "$OUT_BIN") bytes)"
