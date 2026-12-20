#!/usr/bin/env bash
set -euo pipefail

UUID="ssh-quick-toggle@hotamago.github.io"
ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
OUT_ZIP="$DIST_DIR/${UUID}.shell-extension.zip"

STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

if [ ! -f "$ROOT_DIR/dist/extension.js" ]; then
  echo "Error: dist/ is not built. Run 'npm run build' first." >&2
  exit 1
fi

cp -r "$ROOT_DIR/dist/." "$STAGE_DIR/"

if [ -d "$ROOT_DIR/po" ]; then
  if command -v msgfmt >/dev/null 2>&1; then
    for po in "$ROOT_DIR/po"/*.po; do
      [ -f "$po" ] || continue
      lang="$(basename "$po" .po)"
      mkdir -p "$STAGE_DIR/locale/$lang/LC_MESSAGES"
      msgfmt -o "$STAGE_DIR/locale/$lang/LC_MESSAGES/ssh-quick-toggle.mo" "$po"
    done
  elif command -v node >/dev/null 2>&1; then
    node "$ROOT_DIR/scripts/compile-mo.mjs" "$ROOT_DIR/po" "$STAGE_DIR/locale"
  else
    echo "Error: msgfmt or node is required to compile translations." >&2
    exit 1
  fi
fi

glib-compile-schemas "$STAGE_DIR/schemas"

mkdir -p "$DIST_DIR"
rm -f "$OUT_ZIP"

if command -v zip >/dev/null 2>&1; then
  (cd "$STAGE_DIR" && zip -qr "$OUT_ZIP" .)
elif command -v python3 >/dev/null 2>&1; then
  python3 - "$STAGE_DIR" "$OUT_ZIP" <<'PY'
import os
import sys
import zipfile

stage, out_zip = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for root, dirs, files in os.walk(stage):
        dirs.sort()
        files.sort()
        for name in files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, stage)
            zf.write(full, rel)
PY
else
  echo "Error: zip or python3 is required to package extension archive." >&2
  exit 1
fi

echo "Created $OUT_ZIP"
