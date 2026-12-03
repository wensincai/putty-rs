#!/usr/bin/env bash
# Build a macOS .app bundle and .dmg for putty-rs.
#
# Usage (from anywhere):
#   bash installer/macos/package-macos.sh                 # native arch (arm64 or x86_64)
#   bash installer/macos/package-macos.sh --universal     # arm64 + x86_64 in one dmg
#   bash installer/macos/package-macos.sh --skip-build    # reuse existing release binaries
#
# Signing:
#   By default the app is ad-hoc signed (`codesign -s -`), which is enough to
#   run it locally. To distribute without Gatekeeper warnings you need an
#   Apple Developer ID Application certificate and notarization:
#     SIGN_IDENTITY="Developer ID Application: Name (TEAMID)" bash ... --notarize
#   Notarization requires APPLE_ID / APPLE_TEAM_ID / APPLE_APP_PASSWORD in env.
#
# Output: installer/output/putty-rs-<version>-<arch>.dmg

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

VERSION="$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)"
[ -n "$VERSION" ] || { echo "cannot read version from Cargo.toml" >&2; exit 1; }

NATIVE="$(uname -m)"          # arm64 | x86_64
UNIVERSAL=0
SKIP_BUILD=0
NOTARIZE=0
SIGN_IDENTITY="${SIGN_IDENTITY:--}"

while [ $# -gt 0 ]; do
  case "$1" in
    --universal)  UNIVERSAL=1; shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --notarize)   NOTARIZE=1; shift ;;
    -h|--help)    sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 1 ;;
  esac
done

export PATH="$HOME/.cargo/bin:$PATH"

for tool in cargo rustc iconutil sips hdiutil codesign plutil; do
  command -v "$tool" >/dev/null || { echo "required tool not found: $tool" >&2; exit 1; }
done

# ---------------------------------------------------------------------------
# 1. Build release binaries
# ---------------------------------------------------------------------------
if [ "$SKIP_BUILD" -eq 0 ]; then
  echo "==> cargo build --release (native: $NATIVE)"
  cargo build --release
  if [ "$UNIVERSAL" -eq 1 ] && [ "$NATIVE" = "arm64" ]; then
    echo "==> cargo build --release --target x86_64-apple-darwin"
    rustup target add x86_64-apple-darwin >/dev/null
    cargo build --release --target x86_64-apple-darwin
  elif [ "$UNIVERSAL" -eq 1 ] && [ "$NATIVE" = "x86_64" ]; then
    echo "==> cargo build --release --target aarch64-apple-darwin"
    rustup target add aarch64-apple-darwin >/dev/null
    cargo build --release --target aarch64-apple-darwin
  fi
fi

GUI_NATIVE="$ROOT/target/release/pt-gui"
CLI_NATIVE="$ROOT/target/release/pt"
for f in "$GUI_NATIVE" "$CLI_NATIVE"; do
  [ -x "$f" ] || { echo "missing binary: $f (run without --skip-build)" >&2; exit 1; }
done

ARCH_TAG="$NATIVE"
if [ "$UNIVERSAL" -eq 1 ]; then
  ARCH_TAG="universal"
fi

# ---------------------------------------------------------------------------
# 2. Staging area
# ---------------------------------------------------------------------------
STAGE="${MACOS_STAGE_DIR:-$ROOT/target/macos-stage}"
DMG_STAGE="$STAGE/dmg"
APP="$DMG_STAGE/putty-rs.app"
rm -rf "$STAGE"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" \
         "$APP/Contents/Resources/schemes" "$DMG_STAGE"

# Mach-O binaries (lipo for universal).
if [ "$UNIVERSAL" -eq 1 ]; then
  if [ "$NATIVE" = "arm64" ]; then
    OTHER="$ROOT/target/x86_64-apple-darwin/release"
  else
    OTHER="$ROOT/target/aarch64-apple-darwin/release"
  fi
  [ -x "$OTHER/pt-gui" ] && [ -x "$OTHER/pt" ] || {
    echo "missing cross-compiled binaries in $OTHER" >&2; exit 1; }
  echo "==> lipo -create (universal binaries)"
  lipo -create "$GUI_NATIVE" "$OTHER/pt-gui" -output "$APP/Contents/MacOS/pt-gui"
  lipo -create "$CLI_NATIVE" "$OTHER/pt"     -output "$APP/Contents/MacOS/pt"
else
  cp "$GUI_NATIVE" "$APP/Contents/MacOS/pt-gui"
  cp "$CLI_NATIVE" "$APP/Contents/MacOS/pt"
fi
chmod +x "$APP/Contents/MacOS/pt-gui" "$APP/Contents/MacOS/pt"

# Extras folder: standalone CLI + docs, kept out of the drag-to-install row.
EXTRAS="$DMG_STAGE/Extras"
mkdir -p "$EXTRAS"
cp "$APP/Contents/MacOS/pt" "$EXTRAS/pt"
chmod +x "$EXTRAS/pt"

# Info.plist with version substitution.
sed "s|<string>0\.1\.0</string>|<string>$VERSION</string>|g" \
  "$ROOT/installer/macos/Info.plist" > "$APP/Contents/Info.plist"
plutil -lint "$APP/Contents/Info.plist" >/dev/null

# ---------------------------------------------------------------------------
# 3. App icon: PNG -> iconset -> icns
# ---------------------------------------------------------------------------
echo "==> generating AppIcon.icns"
ICONSET="$STAGE/AppIcon.iconset"
mkdir -p "$ICONSET"
SRC="$ROOT/installer/macos/AppIcon.png"
if [ ! -f "$SRC" ]; then
  python3 "$ROOT/installer/macos/make_icon.py" "$SRC"
fi
for size in 16 32 64 128 256 512; do
  sips -z "$size" "$size"        "$SRC" --out "$ICONSET/icon_${size}x${size}.png"        >/dev/null
  double=$((size * 2))
  sips -z "$double" "$double"    "$SRC" --out "$ICONSET/icon_${size}x${size}@2x.png"    >/dev/null
done
# iconutil expects icon_512x512@2x.png to be 1024x1024 (already generated).
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"

# ---------------------------------------------------------------------------
# 4. Resources & docs
# ---------------------------------------------------------------------------
cp "$ROOT/LICENSE"          "$APP/Contents/Resources/LICENSE"
cp "$ROOT/LICENSE-PUTTY"    "$APP/Contents/Resources/LICENSE-PUTTY"
cp "$ROOT/README.md"        "$APP/Contents/Resources/README.md"
cp "$ROOT/assets/schemes/LICENSE" "$APP/Contents/Resources/schemes/LICENSE"
# Keep a copy of the licence in Extras for quick viewing.
cp "$ROOT/LICENSE"          "$EXTRAS/LICENSE.txt"

cat > "$EXTRAS/安装 CLI.command" <<'EOF'
#!/usr/bin/env bash
# Double-click to install the `pt` command-line client to /usr/local/bin.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ ! -w /usr/local/bin ]; then
  echo "需要管理员权限将 pt 安装到 /usr/local/bin，请输入密码："
  sudo install -m 755 "$HERE/pt" /usr/local/bin/pt
else
  install -m 755 "$HERE/pt" /usr/local/bin/pt
fi
echo "已安装：$(command -v pt)"
pt --version
EOF
chmod +x "$EXTRAS/安装 CLI.command"

printf '%s\n' \
  'putty-rs' \
  '' \
  '1. 将 putty-rs.app 拖到“应用程序”文件夹即可使用图形界面。' \
  '2. 命令行客户端 pt 在 Extras 文件夹中。双击“安装 CLI.command”' \
  '   可将其安装到 /usr/local/bin，或手动复制到任意 PATH 目录。' \
  '3. 首次打开若提示“无法验证开发者”，右键点击 app → 打开。' \
  '   如需无警告分发，请用 Developer ID 签名并公证（见 installer/README.md）。' \
  > "$EXTRAS/安装说明.txt.tmp"
mv "$EXTRAS/安装说明.txt.tmp" "$EXTRAS/安装说明.txt"

# ---------------------------------------------------------------------------
# 5. Codesign
# ---------------------------------------------------------------------------
echo "==> codesign ($SIGN_IDENTITY)"
if [ "$SIGN_IDENTITY" = "-" ]; then
  codesign --force --deep --sign - --identifier com.github.wensincai.putty-rs \
           --timestamp=none "$APP"
else
  codesign --force --deep --sign "$SIGN_IDENTITY" --options runtime \
           --identifier com.github.wensincai.putty-rs \
           --entitlements "$ROOT/installer/macos/entitlements.plist" "$APP"
fi
codesign --verify --deep --strict "$APP"

if [ "$NOTARIZE" -eq 1 ]; then
  for v in APPLE_ID APPLE_TEAM_ID APPLE_APP_PASSWORD; do
    [ -n "${!v:-}" ] || { echo "$v is required for notarization" >&2; exit 1; }
  done
  echo "==> notarizing (this may take several minutes)"
  DMG_TMP="$ROOT/installer/output/putty-rs-$VERSION-$ARCH_TAG.dmg"
  xcrun notarytool submit "$DMG_TMP" \
    --apple-id "$APPLE_ID" --team-id "$APPLE_TEAM_ID" \
    --password "$APPLE_APP_PASSWORD" --wait
  xcrun stapler staple "$DMG_TMP"
fi

# ---------------------------------------------------------------------------
# 6. Create the drag-to-install dmg
# ---------------------------------------------------------------------------
OUT_DIR="$ROOT/installer/output"
mkdir -p "$OUT_DIR"
OUT="$OUT_DIR/putty-rs-$VERSION-$ARCH_TAG.dmg"

# Build a background image if missing.
if [ ! -f "$ROOT/installer/macos/background.png" ]; then
  python3 "$ROOT/installer/macos/make_background.py" "$ROOT/installer/macos/background.png"
fi

echo "==> finalizing dmg with Finder layout"
FINALIZE="$ROOT/installer/macos/finalize-dmg.sh"
if [ -x "$FINALIZE" ]; then
  "$FINALIZE" "$DMG_STAGE" "$OUT" "putty-rs $VERSION"
else
  # Fallback: plain compressed dmg without the drag-to-install layout.
  echo "warning: finalize-dmg.sh missing; creating plain dmg" >&2
  rm -f "$OUT"
  hdiutil create -volname "putty-rs $VERSION" -srcfolder "$DMG_STAGE" \
                 -ov -format UDZO "$OUT" >/dev/null
fi
hdiutil verify "$OUT" >/dev/null

echo
echo "==> done: $OUT ($(du -h "$OUT" | cut -f1))"
echo "    arch: $ARCH_TAG"
