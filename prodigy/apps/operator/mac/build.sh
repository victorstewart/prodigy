#!/bin/bash
# Builds the Mac app around a mothership program:
#   build.sh MOTHERSHIP [output directory]
# It is signed for this Mac only, unless PRODIGY_MAC_IDENTITY names a
# certificate to sign with.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../../.." && pwd)
mothership=${1:-}
if [ ! -x "$mothership" ]; then
  echo "usage: $0 MOTHERSHIP [output directory]" >&2
  exit 2
fi
out=${2:-$root/.run/operator/app-macos}
library="$root/.run/operator/macos"
[ -f "$library/libprodigy_operator.a" ] || "$here/../client/build.sh" macos "$library"
export MACOSX_DEPLOYMENT_TARGET=15.0 PRODIGY_OPERATOR_LIB_DIR="$root/.run/operator"
cargo build --manifest-path "$here/Cargo.toml" --release
app="$out/Prodigy.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$here/bundle/Info.plist" "$app/Contents/Info.plist"
cp "$here/../target/release/Prodigy" "$app/Contents/MacOS/Prodigy"
cp "$mothership" "$app/Contents/MacOS/mothership"
icons=$(mktemp -d)
trap 'rm -rf "$icons"' EXIT
mkdir "$icons/Prodigy.iconset"
for size in 16 32 128 256 512; do
  for factor in 1 2; do
    name="icon_${size}x${size}$([ "$factor" = 2 ] && echo @2x || true).png"
    sips -z $((size * factor)) $((size * factor)) "$here/../ios/bundle/Assets.xcassets/AppIcon.appiconset/icon.png" --out "$icons/Prodigy.iconset/$name" >/dev/null
  done
done
iconutil -c icns "$icons/Prodigy.iconset" -o "$app/Contents/Resources/Prodigy.icns"
identity=${PRODIGY_MAC_IDENTITY:--}
options=()
[ "$identity" = - ] || options=(--options runtime --timestamp)
codesign --force --sign "$identity" ${options[@]+"${options[@]}"} "$app/Contents/MacOS/mothership"
codesign --force --sign "$identity" ${options[@]+"${options[@]}"} "$app"
echo "$app"
