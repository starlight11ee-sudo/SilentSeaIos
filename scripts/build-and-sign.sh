#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if ! command -v xcodebuild >/dev/null 2>&1; then
  echo "xcodebuild is unavailable. Run this script on macOS with Xcode installed."
  exit 1
fi

: "${TEAM_ID:?Set TEAM_ID to your Apple Developer Team ID}"
: "${BUNDLE_ID:=com.silentsea.ios}"

ARCHIVE_PATH="$ROOT_DIR/build/SilentSeaIos.xcarchive"
EXPORT_PATH="$ROOT_DIR/build/ipa"
mkdir -p "$ROOT_DIR/build"

xcodebuild \
  -project SilentSeaIos.xcodeproj \
  -scheme SilentSeaIos \
  -configuration Release \
  -archivePath "$ARCHIVE_PATH" \
  -destination 'generic/platform=iOS' \
  DEVELOPMENT_TEAM="$TEAM_ID" \
  PRODUCT_BUNDLE_IDENTIFIER="$BUNDLE_ID" \
  archive

cat > "$ROOT_DIR/build/export-options.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>method</key>
  <string>development</string>
  <key>signingStyle</key>
  <string>automatic</string>
  <key>developmentTeam</key>
  <string>${TEAM_ID}</string>
  <key>compileBitcode</key>
  <false/>
</dict>
</plist>
PLIST

xcodebuild -exportArchive \
  -archivePath "$ARCHIVE_PATH" \
  -exportPath "$EXPORT_PATH" \
  -exportOptionsPlist "$ROOT_DIR/build/export-options.plist"

echo "Signed IPA exported to $EXPORT_PATH"
