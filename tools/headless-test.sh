#!/usr/bin/env bash
# Run the built extension (dist/) and the probe in a private headless GNOME Shell and print the probe results.
# Never touches the real session: own D-Bus session, XDG dirs and dconf. The system bus is real, so the probe
# only reads state and never clicks the toggle.
# Usage: tools/headless-test.sh [OUT_DIR]     (needs gnome-shell, dbus-run-session, glib-compile-schemas)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
UUID=ssh-quick-toggle@hotamago.github.io
OUT=$(mkdir -p "${1:-$ROOT/.headless}" && cd "${1:-$ROOT/.headless}" && pwd)
[ -f "$ROOT/dist/metadata.json" ] || { echo "run npm run build first" >&2; exit 2; }
work=$(mktemp -d "${TMPDIR:-/tmp}/sqt-headless.XXXXXX")
cleanup() {
  python3 -I - "$work/run" <<'PY'
import os, signal, sys
key = ("XDG_RUNTIME_DIR=" + sys.argv[1]).encode()
for p in os.listdir("/proc"):
    if p.isdigit():
        try:
            if key in open(f"/proc/{p}/environ", "rb").read().split(b"\0"):
                os.kill(int(p), signal.SIGTERM)
        except OSError:
            pass
PY
  rm -rf "$work"
}
trap cleanup EXIT
mkdir -p "$work"/{config,run,data/gnome-shell/extensions}
chmod 700 "$work/run"
cp -r "$ROOT/dist" "$work/data/gnome-shell/extensions/$UUID"
cp -r "$ROOT/tools/headless-probe" "$work/data/gnome-shell/extensions/sqt-probe@hotamago.github.io"
cat > "$work/inner.sh" <<'INNER'
#!/bin/sh
gsettings set org.gnome.shell enabled-extensions "['ssh-quick-toggle@hotamago.github.io', 'sqt-probe@hotamago.github.io']"
gsettings set org.gnome.shell disable-user-extensions false
timeout 40 gnome-shell --headless --no-x11 --virtual-monitor 1280x800 > "$PROBE_OUT/shell.log" 2>&1 || true
INNER
chmod +x "$work/inner.sh"
env -i HOME="$HOME" USER="$USER" PATH=/usr/bin:/bin LANG=C.UTF-8 \
  XDG_CONFIG_HOME="$work/config" XDG_DATA_HOME="$work/data" XDG_RUNTIME_DIR="$work/run" \
  GSETTINGS_BACKEND=dconf PROBE_OUT="$OUT" dbus-run-session -- "$work/inner.sh" >/dev/null 2>&1 || true
[ -f "$OUT/probe.txt" ] || { echo "probe wrote nothing; see $OUT/shell.log" >&2; exit 1; }
cat "$OUT/probe.txt"
errors=$(grep -E 'JS ERROR|already disposed|ssh-quick-toggle.*(error|Error)|SshIndicator' "$OUT/shell.log" | grep -v 'will not be loaded' || true)
[ -n "$errors" ] && { echo "--- shell log errors:"; echo "$errors" | head -20; }
if grep -q '^FAIL' "$OUT/probe.txt" || [ -n "$errors" ]; then exit 1; fi
echo "ALL CHECKS PASSED"
