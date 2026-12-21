#!/usr/bin/env bash
# Tony Ford's Server Panel - update an installed panel in place (keeps every setting and site).
# Copyright (c) 2026 Anthony W. Ford, Jr. (Tony Ford) & AI Team (TonyFord.us). All rights reserved.
#   sudo bash update.sh          update to the version in this folder
#   sudo bash update.sh --undo   put the previous panel files back
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo."; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
P=/opt/tfpanel
SAVE=/var/backups/tfpanel-previous
if [ "${1:-}" = "--undo" ]; then
  [ -f "$SAVE/panel.py" ] || { echo "No previous version saved."; exit 1; }
  install -m 644 -o root -g root "$SAVE/panel.py" "$P/panel.py"
  install -m 755 -o root -g root "$SAVE/helper.py" "$P/helper.py"
  [ -f "$SAVE/README.md" ] && install -m 644 "$SAVE/README.md" "$P/README.md"
  systemctl restart tfpanel; echo "Previous panel version put back."; exit 0
fi
for f in panel.py helper.py; do [ -f "$HERE/$f" ] || { echo "Missing $f"; exit 1; }; done
python3 -I -c "import ast,sys;[ast.parse(open(f).read()) for f in sys.argv[1:]]" "$HERE/panel.py" "$HERE/helper.py"
install -d -m 700 "$SAVE"
cp -a "$P/panel.py" "$P/helper.py" "$SAVE/"; [ -f "$P/README.md" ] && cp -a "$P/README.md" "$SAVE/"
tar czf "$SAVE/etc-caddy-$(date +%Y%m%d-%H%M%S).tgz" -C / etc/caddy
install -m 644 -o root -g root "$HERE/panel.py" "$HERE/LICENSE.txt" "$P/"
install -m 755 -o root -g root "$HERE/helper.py" "$P/helper.py"
[ -f "$HERE/README.md" ] && install -m 644 "$HERE/README.md" "$P/"
systemctl restart tfpanel
sleep 3
systemctl is-active --quiet tfpanel && echo "Panel restarted: $(grep -m1 '^VERSION' $P/panel.py)" || { echo "Panel didn't start; putting the old one back."; bash "$0" --undo; exit 1; }
echo "Main site port the panel will keep: $(/usr/bin/python3 -I $P/helper.py domains-info)"
echo "Web server settings were NOT changed by this update."
