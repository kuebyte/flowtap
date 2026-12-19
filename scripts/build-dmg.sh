#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="$ROOT_DIR/build"
APP_BUNDLE="$BUILD_DIR/FlowTap.app"
DMG_PATH="$BUILD_DIR/FlowTap.dmg"

"$ROOT_DIR/scripts/bundle-app.sh"

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

echo "==> Staging DMG contents..."
cp -R "$APP_BUNDLE" "$STAGE_DIR/FlowTap.app"
ln -s /Applications "$STAGE_DIR/Applications"

rm -f "$DMG_PATH"
echo "==> Creating compressed DMG at $DMG_PATH ..."
for attempt in 1 2 3; do
  if hdiutil create \
    -volname "FlowTap" \
    -srcfolder "$STAGE_DIR" \
    -ov \
    -format UDZO \
    -imagekey zlib-level=9 \
    "$DMG_PATH" >/dev/null; then
    break
  fi
  if [[ "$attempt" -eq 3 ]]; then
    echo "Error: hdiutil create failed after 3 attempts" >&2
    exit 1
  fi
  echo "==> hdiutil busy, retrying ($attempt/3)..."
  sleep 2
done

echo "==> Verifying DMG integrity..."
hdiutil verify "$DMG_PATH" >/dev/null

echo "==> DMG ready: $DMG_PATH"
ls -lh "$DMG_PATH"
