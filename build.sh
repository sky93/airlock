#!/bin/bash
# Build Airlock.app (universal: Apple Silicon + Intel) and a release zip in dist/.
#   ./build.sh            build into dist/
#   ./build.sh --install  also copy to ~/Applications and launch
set -euo pipefail
cd "$(dirname "$0")"
VERSION=$(cat VERSION)
APP=dist/Airlock.app
rm -rf dist && mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" dist/obj

for arch in arm64 x86_64; do
  swiftc -O -swift-version 5 -parse-as-library -target "$arch-apple-macos14" \
    app/Airlock.swift -o "dist/obj/Airlock-$arch"
done
lipo -create dist/obj/Airlock-arm64 dist/obj/Airlock-x86_64 -output "$APP/Contents/MacOS/Airlock"
rm -rf dist/obj

# app icon (assets/icon.png is rendered by tools/make-icon.swift)
ICONSET=dist/AppIcon.iconset; mkdir -p "$ICONSET"
for sz in 16 32 128 256 512; do
  sips -z $sz $sz assets/icon.png --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
  sips -z $((sz*2)) $((sz*2)) assets/icon.png --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns" && rm -rf "$ICONSET"

# root-side files the app installs on first launch
install -m 755 scripts/airlock scripts/install.sh scripts/uninstall.sh "$APP/Contents/Resources/"
install -m 644 scripts/pf.anchor scripts/pf.conf scripts/io.github.sky93.airlock.plist "$APP/Contents/Resources/"

cat > "$APP/Contents/Info.plist" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>io.github.sky93.airlock</string>
  <key>CFBundleName</key><string>Airlock</string>
  <key>CFBundleDisplayName</key><string>Airlock</string>
  <key>CFBundleExecutable</key><string>Airlock</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHumanReadableCopyright</key><string>MIT License</string>
</dict></plist>
PL
codesign --force --deep -s - "$APP"

ZIP="dist/Airlock-$VERSION.zip"
ditto -c -k --norsrc --noextattr --noacl --keepParent "$APP" "$ZIP"
echo "built $APP"
echo "zip   $ZIP  sha256 $(shasum -a 256 "$ZIP" | cut -d' ' -f1)"

if [ "${1:-}" = "--install" ]; then
  pkill -x Airlock 2>/dev/null || true
  rm -rf ~/Applications/Airlock.app && cp -R "$APP" ~/Applications/
  open ~/Applications/Airlock.app
fi
