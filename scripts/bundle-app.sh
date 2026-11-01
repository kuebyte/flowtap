#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_PKG_DIR="$ROOT_DIR/app"
BUILD_DIR="$ROOT_DIR/build"
APP_BUNDLE="$BUILD_DIR/FlowTap.app"

echo "==> Building FlowTap (Swift release)..."
cd "$APP_PKG_DIR"

# macOS 27 CLT omits SwiftUIMacros plugin required by MacOSX27.0.sdk's @State macro;
# prefer MacOSX26.5.sdk automatically when building with CommandLineTools.
SDK_FLAGS=()
CLT_SDK26="/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk"
if [[ -d "$CLT_SDK26" ]] && [[ "$(xcode-select -p 2>/dev/null || true)" == "/Library/Developer/CommandLineTools" ]]; then
  export SDKROOT="$CLT_SDK26"
  SDK_FLAGS=(--sdk "$CLT_SDK26")
fi

swift build -c release "${SDK_FLAGS[@]}"

BIN_PATH="$(swift build -c release "${SDK_FLAGS[@]}" --show-bin-path)/FlowTap"
if [[ ! -x "$BIN_PATH" ]]; then
  echo "Error: compiled binary not found at $BIN_PATH" >&2
  exit 1
fi

# Rule #1: Strictly retain ONLY ONE compiled .app bundle on this machine.
pkill -x FlowTap 2>/dev/null || true
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources/Flags"

cp "$BIN_PATH" "$APP_BUNDLE/Contents/MacOS/FlowTap"
chmod +x "$APP_BUNDLE/Contents/MacOS/FlowTap"
cp "$APP_PKG_DIR/Resources/Info.plist" "$APP_BUNDLE/Contents/Info.plist"

if [[ -f "$APP_PKG_DIR/Resources/Icons/AppIcon.icns" ]]; then
  cp "$APP_PKG_DIR/Resources/Icons/AppIcon.icns" "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
fi

if [[ -d "$APP_PKG_DIR/Resources/Flags" ]]; then
  cp "$APP_PKG_DIR/Resources/Flags/"*.png "$APP_BUNDLE/Contents/Resources/Flags/"
fi

# Ad-hoc sign cleanly so macOS launches without Gatekeeper warnings for local builds
codesign --force --deep --sign - "$APP_BUNDLE" >/dev/null 2>&1 || true

# Clean any accidental duplicate .app inside the repo
find "$ROOT_DIR" -maxdepth 4 -name "*.app" ! -path "$APP_BUNDLE" -exec rm -rf {} +

echo "==> Single FlowTap.app ready at: $APP_BUNDLE"
du -sh "$APP_BUNDLE"
