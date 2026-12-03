#!/usr/bin/env bash
# Create a drag-to-install dmg from a staging directory using dmgbuild.
#
# Usage: finalize-dmg.sh <staging-dir> <output.dmg> <volume-name>
#
# dmgbuild writes the .DS_Store directly (no Finder automation required), so
# this works inside the sandbox and on CI. Requires `python3 -m pip install
# dmgbuild`.

set -euo pipefail

STAGE="$1"
OUT="$2"
VOLNAME="${3:-putty-rs}"

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SETTINGS="$ROOT/installer/macos/dmgbuild_settings.py"
BG_SRC="$ROOT/installer/macos/background.png"

if ! python3 -c "import dmgbuild" 2>/dev/null; then
  echo "  error: dmgbuild not installed (python3 -m pip install dmgbuild)" >&2
  exit 1
fi

if [ ! -f "$BG_SRC" ]; then
  python3 "$ROOT/installer/macos/make_background.py" "$BG_SRC"
fi

export DMG_STAGE="$STAGE"
export DMG_BACKGROUND="$BG_SRC"
export DMG_VERSION="$(awk -F'"' '/^version = /{print $2; exit}' "$ROOT/Cargo.toml")"

rm -f "$OUT"
echo "  dmgbuild: $VOLNAME -> $OUT"
dmgbuild -s "$SETTINGS" "$VOLNAME" "$OUT"
echo "  dmg ready: $OUT"
