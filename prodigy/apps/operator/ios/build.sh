#!/bin/bash
# Builds the iPhone and iPad app: build.sh simulator|device [output directory]
# A device build needs PRODIGY_IOS_TEAM, and an Apple account in Xcode.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
case "${1:-}" in
  simulator) platform=ios-simulator target=aarch64-apple-ios-sim sdk=iphonesimulator ;;
  device) platform=ios target=aarch64-apple-ios sdk=iphoneos ;;
  *) echo "usage: $0 simulator|device [output directory]" >&2; exit 2 ;;
esac
out=${2:-$root/.run/operator/app-$platform}
team=${PRODIGY_IOS_TEAM:-}
if [ "$sdk" = iphoneos ] && [ -z "$team" ]; then
  echo "Set PRODIGY_IOS_TEAM to the Apple development team that signs the app." >&2
  exit 2
fi
[ -f "$root/.run/operator/$platform/libprodigy_operator.a" ] || "$here/../client/build.sh" "$platform" "$root/.run/operator/$platform"
export IPHONEOS_DEPLOYMENT_TARGET=18.0 PRODIGY_OPERATOR_LIB_DIR="$root/.run/operator"
# The linker takes three exception personalities at most, and the Rust and C++
# parts need all of them. No Objective-C here throws.
export "CFLAGS_${target//-/_}=-fno-objc-exceptions"
cargo build --manifest-path "$here/Cargo.toml" --release --target "$target"
cmake -S "$here" -B "$out" -G Xcode -DCMAKE_SYSTEM_NAME=iOS -DCMAKE_OSX_SYSROOT="$sdk" \
  -DCMAKE_OSX_ARCHITECTURES=arm64 -DCMAKE_OSX_DEPLOYMENT_TARGET=18.0 -DPRODIGY_IOS_TEAM="$team" \
  -DPRODIGY_APP_LIBRARY="$here/../target/$target/release/libprodigy_operator_ios.a" >/dev/null
cmake --build "$out" --config Release -- -quiet ${team:+-allowProvisioningUpdates}
echo "$out/Release-$sdk/Prodigy.app"
