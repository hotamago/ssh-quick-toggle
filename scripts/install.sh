#!/usr/bin/env bash
set -euo pipefail

UUID="ssh-quick-toggle@hotamago.github.io"
SCHEMA="org.gnome.shell.extensions.ssh-quick-toggle.gschema.xml"
ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"

SYSTEM=0
UNINSTALL=0
DESTDIR=""

usage() {
  cat <<'EOF'
Usage: install.sh [OPTIONS]

Install or uninstall SSH Quick Toggle GNOME Shell extension.

Options:
  --system          Install system-wide under /usr/share/gnome-shell/extensions
  --destdir PATH    Prefix installation directory (for distro packaging)
  --uninstall       Remove the installed extension files
  -h, --help        Show this help message
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --system) SYSTEM=1 ;;
    --uninstall) UNINSTALL=1 ;;
    --destdir)
      shift
      [ $# -gt 0 ] || { echo "Error: --destdir requires a path" >&2; exit 2; }
      DESTDIR="${1%/}"
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
  shift
done

if [ "$SYSTEM" -eq 1 ]; then
  BASE_SHARE="/usr/share"
  if [ "$EUID" -ne 0 ] && [ -z "$DESTDIR" ]; then
    echo "Error: --system requires root privileges (use sudo)." >&2
    exit 1
  fi
else
  DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
  BASE_SHARE="$DATA_HOME"
fi

EXT_DIR="${DESTDIR}${BASE_SHARE}/gnome-shell/extensions/${UUID}"
SYS_SCHEMA_DIR="${DESTDIR}/usr/share/glib-2.0/schemas"

if [ "$UNINSTALL" -eq 1 ]; then
  rm -rf "$EXT_DIR"
  if [ "$SYSTEM" -eq 1 ] && [ -f "${SYS_SCHEMA_DIR}/${SCHEMA}" ]; then
    rm -f "${SYS_SCHEMA_DIR}/${SCHEMA}"
    if [ -z "$DESTDIR" ] && command -v glib-compile-schemas >/dev/null 2>&1; then
      glib-compile-schemas "$SYS_SCHEMA_DIR"
    fi
  fi
  echo "Uninstalled ${UUID} from ${EXT_DIR}."
  exit 0
fi

command -v glib-compile-schemas >/dev/null 2>&1 || {
  echo "Error: glib-compile-schemas not found (install libglib2.0-bin / glib2)." >&2
  exit 1
}

if [ ! -f "$ROOT_DIR/dist/extension.js" ]; then
  echo "Error: dist/ is not built. Run 'npm run build' first." >&2
  exit 1
fi

rm -rf "$EXT_DIR"
mkdir -p "$EXT_DIR"
cp -r "$ROOT_DIR/dist/." "$EXT_DIR/"

if [ -d "$ROOT_DIR/po" ]; then
  if command -v msgfmt >/dev/null 2>&1; then
    for po in "$ROOT_DIR/po"/*.po; do
      [ -f "$po" ] || continue
      lang="$(basename "$po" .po)"
      mkdir -p "$EXT_DIR/locale/$lang/LC_MESSAGES"
      msgfmt -o "$EXT_DIR/locale/$lang/LC_MESSAGES/ssh-quick-toggle.mo" "$po"
    done
  elif command -v node >/dev/null 2>&1; then
    node "$ROOT_DIR/scripts/compile-mo.mjs" "$ROOT_DIR/po" "$EXT_DIR/locale"
  else
    echo "Warning: neither msgfmt nor node found; skipping translation compilation." >&2
  fi
fi

glib-compile-schemas "$EXT_DIR/schemas"

if [ "$SYSTEM" -eq 1 ]; then
  mkdir -p "$SYS_SCHEMA_DIR"
  cp "$EXT_DIR/schemas/$SCHEMA" "$SYS_SCHEMA_DIR/"
  if [ -z "$DESTDIR" ]; then
    glib-compile-schemas "$SYS_SCHEMA_DIR"
  fi
  chown -R root:root "$EXT_DIR"
  chmod -R u=rwX,go=rX "$EXT_DIR"
fi

echo "Installed ${UUID} to ${EXT_DIR}."
if [ -z "$DESTDIR" ]; then
  echo "Enable with: gnome-extensions enable ${UUID}"
  if [ "${XDG_SESSION_TYPE:-}" = "wayland" ]; then
    echo "Note: On Wayland, log out and log back in before enabling for the first time."
  fi
fi
