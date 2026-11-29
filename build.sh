#!/bin/sh
set -eu

cd "$(dirname "$0")"
output=$(mktemp -d /tmp/tunnelwatch.XXXXXX)
app="$output/TunnelWatch.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp Info.plist "$app/Contents/Info.plist"
cp Assets/chatgpt.png Assets/claude.png Assets/TunnelWatch.icns "$app/Contents/Resources/"
for arch in arm64 x86_64; do
    xcrun swiftc -swift-version 6 -target "$arch-apple-macosx13.0" \
        -o "$output/TunnelWatch-$arch" Checks.swift Model.swift Probes.swift TunnelWatch.swift WebRTC.swift
done
xcrun lipo -create "$output/TunnelWatch-arm64" "$output/TunnelWatch-x86_64" \
    -output "$app/Contents/MacOS/TunnelWatch"
rm "$output/TunnelWatch-arm64" "$output/TunnelWatch-x86_64"
codesign --force --sign - "$app" >&2
printf '%s\n' "$app"
