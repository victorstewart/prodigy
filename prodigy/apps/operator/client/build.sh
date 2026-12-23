#!/bin/bash
# Builds libprodigy_operator.a: the device client and everything it uses
# (libcrypto, libaegis, the Noise backend, gxhash) in one object that exports
# only prodigy_operator_*, so it links beside any other Rust or C library.
#
#   client/build.sh macos|ios|ios-simulator OUTPUT_DIR
#
# Sources and headers come from the Depos root the macOS Mothership build
# made; archives are checked against the same DepoFiles.
set -euo pipefail

platform=${1:?platform}
output=${2:?output directory}
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
depos=${PRODIGY_DEPOS_ROOT:-$root/.run/mothership-macos/depos-root}
basics=${PRODIGY_BASICS_SOURCE_DIR:-$root/../basics}
store=$(echo "$depos"/store/macos-*)
[ -d "$store" ] || { echo "Build prodigy/mothership/macos first, or set PRODIGY_DEPOS_ROOT." >&2; exit 1; }
[ -f "$basics/platform/darwin/compat.h" ] || { echo "Set PRODIGY_BASICS_SOURCE_DIR to a Basics checkout with platform/darwin." >&2; exit 1; }

case "$platform" in
  macos) sdk=macosx triple=arm64-apple-macos15.0 rust=aarch64-apple-darwin openssl=darwin64-arm64-cc ld=macos minimum=15.0 ;;
  ios) sdk=iphoneos triple=arm64-apple-ios18.0 rust=aarch64-apple-ios openssl=ios64-xcrun ld=ios minimum=18.0 ;;
  ios-simulator) sdk=iphonesimulator triple=arm64-apple-ios18.0-simulator rust=aarch64-apple-ios-sim openssl=iossimulator-arm64-xcrun ld=ios-simulator minimum=18.0 ;;
  *) echo "unknown platform $platform" >&2; exit 1 ;;
esac
sysroot=$(xcrun --sdk "$sdk" --show-sdk-path)
sdk_version=$(xcrun --sdk "$sdk" --show-sdk-version)
work=$output/work
mkdir -p "$work"
jobs=$(sysctl -n hw.ncpu)

# unpack NAME: a fresh copy of the pinned source of one dependency.
unpack()
{
  local file=$root/depofiles/$1.DepoFile archive wanted
  wanted=$(awk '$1 == "SHA256" { print $2 }' "$file")
  archive=$(ls "$depos/downloads/$1/release/$(awk '$1 == "VERSION" { print $2; exit }' "$file")"/*.tar.gz)
  [ "$(shasum -a 256 "$archive" | cut -d' ' -f1)" = "$wanted" ] || { echo "$archive does not match $file" >&2; exit 1; }
  rm -rf "$work/$1"
  mkdir -p "$work/$1"
  tar -xzf "$archive" -C "$work/$1" --strip-components 1
}

if [ ! -f "$work/openssl.done" ]; then
  unpack openssl
  (cd "$work/openssl"
   CFLAGS="-Os -target $triple -isysroot $sysroot" ./Configure "$openssl" no-shared no-tests no-docs no-apps no-quic no-engine no-module \
     no-async no-legacy no-dso no-ui-console no-tls no-dtls no-cms no-ts no-ocsp no-srp no-psk no-gost no-idea no-seed no-camellia no-aria no-sm2 no-sm3 no-sm4
   make build_generated
   make -j"$jobs" libcrypto.a) > "$work/openssl.log" 2>&1 || { tail -30 "$work/openssl.log" >&2; exit 1; }
  touch "$work/openssl.done"
fi

if [ ! -f "$work/aegis.done" ]; then
  unpack aegis
  (cd "$work/aegis"
   mkdir objects
   for source in $(find src -name '*.c' ! -path '*/test/*'); do
     xcrun --sdk "$sdk" clang -target "$triple" -isysroot "$sysroot" -O3 -Isrc/include -c "$source" -o "objects/$(echo "$source" | tr / _).o"
   done
   xcrun ar -rcs libaegis.a objects/*.o)
  touch "$work/aegis.done"
fi

export IPHONEOS_DEPLOYMENT_TARGET=18.0 MACOSX_DEPLOYMENT_TARGET=15.0
if [ ! -f "$work/gxhash.done" ]; then
  unpack gxhash
  # As depofiles/gxhash.DepoFile: this no-std library does not use rustversion.
  sed -i '' '/^rustversion = /d' "$work/gxhash/Cargo.toml"
  RUSTFLAGS='-C target-feature=+aes,+neon' cargo build --release --target "$rust" --target-dir "$work/gxhash-target" --manifest-path "$work/gxhash/ffi/Cargo.toml"
  touch "$work/gxhash.done"
fi
cargo build --locked --release --target "$rust" --target-dir "$work/noise-target" --manifest-path "$root/prodigy/crypto/noise/Cargo.toml"

includes="-I$basics/platform/darwin -I$basics -I$root"
for directory in "$store"/*/release/*/include; do includes="$includes -I$directory"; done
# shellcheck disable=SC2086
xcrun --sdk "$sdk" clang++ -target "$triple" -isysroot "$sysroot" -std=gnu++26 -Os -DNDEBUG -DUSE_MIMALLOC=0 -DBASICS_ENABLE_TIDESDB=0 \
  -DCARES_STATICLIB $includes "-I$store/simdjson/release/$(ls "$store/simdjson/release")/include/simdjson" \
  -include "$basics/platform/darwin/compat.h" -Wno-everything -Werror=unguarded-availability-new \
  -c "$here/operator.client.cpp" -o "$work/client.o"

xcrun --sdk "$sdk" ld -r -arch arm64 -platform_version "$ld" "$minimum" "$sdk_version" -syslibroot "$sysroot" \
  -exported_symbol '_prodigy_operator_*' -o "$work/operator.o" "$work/client.o" \
  "$work/openssl/libcrypto.a" "$work/aegis/libaegis.a" \
  "$work/noise-target/$rust/release/libprodigy_noise.a" "$work/gxhash-target/$rust/release/libgxhash.a"
rm -f "$output/libprodigy_operator.a"
xcrun ar -rcs "$output/libprodigy_operator.a" "$work/operator.o"
echo "$output/libprodigy_operator.a"
