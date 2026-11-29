#!/bin/sh
set -eu

cd "$(dirname "$0")"
output=$(mktemp -d /tmp/tunnelwatch.XXXXXX)
app="$output/TunnelWatch.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp Info.plist "$app/Contents/Info.plist"
cp Assets/chatgpt.png Assets/claude.png "$app/Contents/Resources/"
xcrun swiftc -swift-version 6 -target "$(uname -m)-apple-macosx13.0" \
    -o "$app/Contents/MacOS/TunnelWatch" Checks.swift Model.swift Probes.swift TunnelWatch.swift WebRTC.swift
codesign --force --sign - "$app" >&2
printf '%s\n' "$app"
