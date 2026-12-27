#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Builds the Windows installer. Needs Go and makensis (NSIS); works on Linux and Mac:
#   packaging/windows.sh <folder for the result>
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p "$1"
out=$(cd "$1" && pwd)
v=$(sed -n 's/^const version = "\(.*\)"/\1/p' main.go)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w -H windowsgui" -o "$work/lurewall-client.exe" .
"${MAKENSIS:-makensis}" -V2 -DVERSION="$v" -DNUMBER="${v%%-*}.0" -DEXE="$work/lurewall-client.exe" -DOUT="$out/Lurewall-Client-$v-setup.exe" packaging/windows.nsi
echo "$out/Lurewall-Client-$v-setup.exe"
