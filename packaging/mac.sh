#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Builds the Mac app and its disk image, for Apple silicon and Intel. Run on a Mac:
#   packaging/mac.sh <folder for the result>
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p "$1"
out=$(cd "$1" && pwd)
v=$(sed -n 's/^const version = "\(.*\)"/\1/p' main.go)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
app="$work/disk/Lurewall Client.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
for a in arm64 amd64; do
  CGO_ENABLED=0 GOOS=darwin GOARCH=$a go build -trimpath -ldflags "-s -w" -o "$work/$a" .
done
lipo -create "$work/arm64" "$work/amd64" -output "$app/Contents/MacOS/lurewall-client"
cp packaging/icon.icns "$app/Contents/Resources/"
cp LICENSE "$app/Contents/Resources/LICENSE.txt"
sed "s/@VERSION@/${v%%-*}/g" packaging/Info.plist > "$app/Contents/Info.plist"
plutil -lint "$app/Contents/Info.plist"
codesign --force --sign - --identifier org.lurewall.client "$app" # ad hoc: no Apple account behind it
codesign --verify --deep --strict "$app"
ln -s /Applications "$work/disk/Applications"
dmg="$out/Lurewall-Client-$v.dmg"
rm -f "$dmg"
hdiutil create -quiet -volname "Lurewall Client" -srcfolder "$work/disk" -fs HFS+ -format UDZO "$dmg"
hdiutil verify -quiet "$dmg"
echo "$dmg"
