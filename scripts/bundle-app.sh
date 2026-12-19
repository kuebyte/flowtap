#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_PKG_DIR="$ROOT_DIR/app"
CORE_DIR="$ROOT_DIR/core"
BUILD_DIR="$ROOT_DIR/build"
APP_BUNDLE="$BUILD_DIR/FlowTap.app"

echo "==> 1/3 Building Go core daemon (flowtapd, min macOS 14.0)..."
TMP_BIN="$(mktemp -d)"
trap 'rm -rf "$TMP_BIN"' EXIT
(
  cd "$CORE_DIR"
  CGO_ENABLED=1 \
  CGO_CFLAGS="-mmacosx-version-min=14.0" \
  CGO_LDFLAGS="-mmacosx-version-min=14.0" \
  go build -ldflags="-s -w" -o "$TMP_BIN/flowtapd" ./cmd/flowtapd
)

echo "==> 2/3 Building SwiftUI app (FlowTap release)..."
cd "$APP_PKG_DIR"
SDK_FLAGS=()
CLT_SDK26="/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk"
if [[ -d "$CLT_SDK26" ]] && [[ "$(xcode-select -p 2>/dev/null || true)" == "/Library/Developer/CommandLineTools" ]]; then
  export SDKROOT="$CLT_SDK26"
  SDK_FLAGS=(--sdk "$CLT_SDK26")
fi

swift build -c release ${SDK_FLAGS[@]+"${SDK_FLAGS[@]}"}
BIN_PATH="$(swift build -c release ${SDK_FLAGS[@]+"${SDK_FLAGS[@]}"} --show-bin-path)/FlowTap"
if [[ ! -x "$BIN_PATH" ]]; then
  echo "Error: compiled binary not found at $BIN_PATH" >&2
  exit 1
fi

echo "==> 3/3 Assembling single self-contained FlowTap.app..."
# Rule #1: Strictly retain ONLY ONE compiled .app bundle on this machine.
pkill -x FlowTap 2>/dev/null || true
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" \
         "$APP_BUNDLE/Contents/Helpers" \
         "$APP_BUNDLE/Contents/Resources/Flags"

cp "$BIN_PATH" "$APP_BUNDLE/Contents/MacOS/FlowTap"
chmod +x "$APP_BUNDLE/Contents/MacOS/FlowTap"

cp "$TMP_BIN/flowtapd" "$APP_BUNDLE/Contents/Helpers/flowtapd"
chmod +x "$APP_BUNDLE/Contents/Helpers/flowtapd"

cp "$APP_PKG_DIR/Resources/Info.plist" "$APP_BUNDLE/Contents/Info.plist"

if [[ -f "$APP_PKG_DIR/Resources/Icons/AppIcon.icns" ]]; then
  cp "$APP_PKG_DIR/Resources/Icons/AppIcon.icns" "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
fi

if [[ -d "$APP_PKG_DIR/Resources/Flags" ]]; then
  cp "$APP_PKG_DIR/Resources/Flags/"*.png "$APP_BUNDLE/Contents/Resources/Flags/"
fi

if [[ -f "$ROOT_DIR/data/dbip-country-lite.mmdb" ]]; then
  cp "$ROOT_DIR/data/dbip-country-lite.mmdb" "$APP_BUNDLE/Contents/Resources/geoip.mmdb"
fi

if [[ -f "$ROOT_DIR/skills/flowtap/SKILL.md" ]]; then
  cp "$ROOT_DIR/skills/flowtap/SKILL.md" "$APP_BUNDLE/Contents/Resources/flowtap-skill.md"
fi

codesign --force --deep --sign - "$APP_BUNDLE" >/dev/null 2>&1 || true

# Clean any accidental duplicate .app inside the repo
find "$ROOT_DIR" -maxdepth 4 -name "*.app" ! -path "$APP_BUNDLE" -exec rm -rf {} +

# If LaunchDaemon is already installed, hot-reload flowtapd automatically (zero password, zero clicks!)
if [[ -f "/Library/LaunchDaemons/com.flowtap.daemon.plist" && -S "/var/run/flowtapd.sock" ]]; then
  echo "==> Hot-reloading running flowtapd via LaunchDaemon..."
  python3 - <<'PY' >/dev/null 2>&1 || true
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(1.5)
s.connect("/var/run/flowtapd.sock")
s.sendall(b'{"id":"reload","method":"restart"}\n')
s.recv(1024)
s.close()
PY
fi

echo "==> Single FlowTap.app (with embedded flowtapd) ready at: $APP_BUNDLE"
du -sh "$APP_BUNDLE"
