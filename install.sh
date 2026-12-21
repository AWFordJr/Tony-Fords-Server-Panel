#!/usr/bin/env bash
# =============================================================================
#  Tony Ford's Server Panel - installer for a fresh Ubuntu server (24.04 / 26.04)
#  Copyright (c) 2026 Anthony W. Ford, Jr. (Tony Ford) & AI Team (TonyFord.us). All rights reserved.
#  Free to use and share unmodified. See LICENSE.txt.
#
#  Run as root from the folder you unzipped:
#      sudo bash install.sh
#      sudo bash install.sh --timezone America/New_York
#      (Python Forums is installed from the panel's app library. --forums FILE.zip uses
#       a different forums ZIP instead, --no-forums skips it.)
#
#  Running it again later updates the panel and keeps all settings and data.
# =============================================================================
set -euo pipefail

FORUMS_ZIP=""
TIMEZONE=""
HARDEN_SSH=0
NO_FORUMS=0
while [ $# -gt 0 ]; do
  case "$1" in
    --forums) FORUMS_ZIP="$2"; shift 2 ;;
    --timezone) TIMEZONE="$2"; shift 2 ;;
    --harden-ssh) HARDEN_SSH=1; shift ;;
    --no-forums) NO_FORUMS=1; shift ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) echo "Unknown option: $1"; exit 1 ;;
  esac
done

say() { printf '\n\033[1;33m==> %s\033[0m\n' "$*"; }
die() { printf '\n\033[1;31mStopped: %s\033[0m\n' "$*"; exit 1; }

[ "$(id -u)" -eq 0 ] || die "please run with sudo:  sudo bash install.sh"
. /etc/os-release
[ "${ID:-}" = "ubuntu" ] || die "this installer is made for Ubuntu (found: ${PRETTY_NAME:-unknown})."
HERE="$(cd "$(dirname "$0")" && pwd)"
for f in panel.py helper.py LICENSE.txt; do [ -f "$HERE/$f" ] || die "missing $f next to install.sh"; done
if [ -n "$FORUMS_ZIP" ]; then
  [ -f "$FORUMS_ZIP" ] || die "can't find the forums ZIP: $FORUMS_ZIP"
  FORUMS_ZIP="$(cd "$(dirname "$FORUMS_ZIP")" && pwd)/$(basename "$FORUMS_ZIP")"
fi

PANEL_DIR=/opt/tfpanel
DATA=/var/lib/tfpanel
FORUMS=/srv/pythonforums
BACKUPS=/var/backups/pythonforums

say "Installing the programs the server needs (a few minutes)"
export DEBIAN_FRONTEND=noninteractive
apt-get update -q
apt-get install -y -q python3 python3-venv sudo ufw fail2ban unattended-upgrades vnstat caddy \
  ca-certificates curl tzdata >/dev/null
apt-get install -y -q python3-systemd >/dev/null 2>&1 || true   # lets fail2ban read the systemd journal

if [ -n "$TIMEZONE" ]; then
  say "Setting the server clock to $TIMEZONE"
  timedatectl set-timezone "$TIMEZONE" || echo "Couldn't set that time zone, skipping."
fi

say "Making the service accounts"
id forums  >/dev/null 2>&1 || useradd --system --home-dir "$FORUMS" --shell /usr/sbin/nologin forums
id tfpanel >/dev/null 2>&1 || useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin tfpanel
usermod -aG forums tfpanel

say "Copying the panel"
install -d -m 755 -o root -g root "$PANEL_DIR"
install -m 644 -o root -g root "$HERE/panel.py" "$HERE/LICENSE.txt" "$PANEL_DIR/"
install -m 755 -o root -g root "$HERE/helper.py" "$PANEL_DIR/helper.py"
[ -f "$HERE/README.md" ] && install -m 644 "$HERE/README.md" "$PANEL_DIR/"
if [ ! -x "$PANEL_DIR/.venv/bin/python" ]; then python3 -m venv "$PANEL_DIR/.venv"; fi
"$PANEL_DIR/.venv/bin/pip" install -q --disable-pip-version-check Flask==3.1.3 waitress==3.0.2 segno==1.6.6
# the app library (root-owned, so only what ships with the panel can be installed)
if [ -d "$HERE/apps" ]; then
  rm -rf "$PANEL_DIR/apps.new" && cp -r "$HERE/apps" "$PANEL_DIR/apps.new"
  rm -rf "$PANEL_DIR/apps" && mv "$PANEL_DIR/apps.new" "$PANEL_DIR/apps"
fi
chown -R root:root "$PANEL_DIR"
chmod -R u=rwX,go=rX "$PANEL_DIR/apps" 2>/dev/null || true

install -d -m 700 -o tfpanel -g tfpanel "$DATA" "$DATA/incoming" "$DATA/trash"
install -d -m 750 -o tfpanel -g tfpanel "$BACKUPS"
install -d -m 2770 -o forums -g forums "$FORUMS"
install -d -m 755 -o root -g root /srv/apps

say "Allowing the panel to run only its own checked root actions"
cat > /etc/sudoers.d/tfpanel <<'EOF'
# Tony Ford's Server Panel: the panel user may run ONLY the root helper, nothing else.
tfpanel ALL=(root) NOPASSWD: /usr/bin/python3 -I /opt/tfpanel/helper.py *
EOF
chmod 440 /etc/sudoers.d/tfpanel
visudo -cf /etc/sudoers.d/tfpanel >/dev/null || { rm -f /etc/sudoers.d/tfpanel; die "sudo rule check failed"; }

say "Setting up the services"
cat > /etc/systemd/system/tfpanel.service <<EOF
[Unit]
Description=Tony Ford's Server Panel
After=network-online.target

[Service]
User=tfpanel
Group=tfpanel
Environment=TFPANEL_DATA=$DATA TFPANEL_FORUMS=$FORUMS TFPANEL_BACKUPS=$BACKUPS TFPANEL_HELPER=$PANEL_DIR/helper.py
Environment=TFPANEL_HOST=127.0.0.1 TFPANEL_PORT=8090 TFPANEL_APPS=$PANEL_DIR/apps
ExecStart=$PANEL_DIR/.venv/bin/python $PANEL_DIR/panel.py serve
UMask=0007
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/tfpanel-backup.service <<EOF
[Unit]
Description=Nightly forums backup (Tony Ford's Server Panel)

[Service]
Type=oneshot
User=tfpanel
Group=tfpanel
Environment=TFPANEL_DATA=$DATA TFPANEL_FORUMS=$FORUMS TFPANEL_BACKUPS=$BACKUPS TFPANEL_HELPER=$PANEL_DIR/helper.py TFPANEL_APPS=$PANEL_DIR/apps
ExecStart=$PANEL_DIR/.venv/bin/python $PANEL_DIR/panel.py daily-backup
EOF

cat > /etc/systemd/system/tfpanel-backup.timer <<'EOF'
[Unit]
Description=Nightly forums backup at 4 AM

[Timer]
OnCalendar=*-*-* 04:00:00
RandomizedDelaySec=10m
Persistent=true

[Install]
WantedBy=timers.target
EOF

cat > /usr/local/bin/tfpanel <<EOF
#!/bin/sh
# Panel commands over SSH, e.g.:  sudo tfpanel setup-token | reset-password NAME | reset-2fa NAME
export TFPANEL_DATA=$DATA TFPANEL_FORUMS=$FORUMS TFPANEL_BACKUPS=$BACKUPS TFPANEL_HELPER=$PANEL_DIR/helper.py TFPANEL_APPS=$PANEL_DIR/apps
exec runuser -u tfpanel -- $PANEL_DIR/.venv/bin/python $PANEL_DIR/panel.py "\$@"
EOF
chmod 755 /usr/local/bin/tfpanel

if [ ! -f /etc/caddy/Caddyfile ] || ! grep -q "Tony Ford's Server Panel" /etc/caddy/Caddyfile; then
  [ -f /etc/caddy/Caddyfile ] && cp /etc/caddy/Caddyfile /etc/caddy/Caddyfile.before-tfpanel
  printf '# Written by Tony Ford'"'"'s Server Panel. Change domains in the panel, not here.\n:80 {\n\trespond "Server is running. No domain set up yet." 200\n}\n' > /etc/caddy/Caddyfile
fi

systemctl daemon-reload
systemctl enable --now caddy >/dev/null 2>&1 || true
systemctl reload caddy >/dev/null 2>&1 || systemctl restart caddy || true
systemctl enable --now vnstat >/dev/null 2>&1 || true
systemctl enable --now tfpanel-backup.timer >/dev/null
systemctl enable tfpanel >/dev/null
systemctl restart tfpanel

H="/usr/bin/python3 -I $PANEL_DIR/helper.py"
say "Turning on the firewall (SSH, web and HTTPS stay open)"
$H ufw enable nosafe >/dev/null && echo "Firewall on."
say "Turning on the brute-force blocker"
$H f2b enable >/dev/null && echo "Blocker on." || echo "Blocker couldn't start yet; you can turn it on in the panel."
say "Turning on automatic security updates"
$H updates auto-on >/dev/null && echo "Automatic security updates on."

if [ "$HARDEN_SSH" = 1 ]; then
  if [ -s /root/.ssh/authorized_keys ]; then
    say "Making SSH key-only (passwords off for SSH)"
    printf 'PasswordAuthentication no\nPermitRootLogin prohibit-password\nKbdInteractiveAuthentication no\n' > /etc/ssh/sshd_config.d/10-tfpanel.conf
    systemctl reload ssh || systemctl reload sshd || true
  else
    echo "Skipped SSH hardening: no SSH key found in /root/.ssh/authorized_keys (so you won't get locked out)."
  fi
fi

if [ -n "$FORUMS_ZIP" ]; then
  say "Installing the Python Forums from $FORUMS_ZIP"
  cp "$FORUMS_ZIP" "$DATA/incoming/forums-install.zip"
  chown tfpanel:tfpanel "$DATA/incoming/forums-install.zip"
  $H app-install pythonforums forums-install.zip | sed '$d' || true
elif [ "$NO_FORUMS" = 0 ] && [ -f "$PANEL_DIR/apps/pythonforums/app.json" ] && [ ! -f "$FORUMS/forums.py" ]; then
  say "Installing the Python Forums"
  $H app-install pythonforums | sed '$d' || true
fi
if [ -f "$FORUMS/forums.py" ]; then
  sleep 3
  systemctl is-active --quiet pythonforums && echo "Forums are running." || echo "Forums didn't start; check Logs in the panel."
fi

sleep 2
CODE="$(/usr/local/bin/tfpanel setup-token 2>/dev/null || true)"
IP="$(hostname -I | awk '{print $1}')"
cat <<EOF

=====================================================================
  Tony Ford's Server Panel is installed!
=====================================================================
  The panel is private: it only listens on this server (127.0.0.1:8090).

  To open it from your own computer, run this in PowerShell / Terminal:
      ssh -L 8090:127.0.0.1:8090 root@$IP
  then open  http://localhost:8090  in your browser (keep SSH open).

  First-time setup code:  $CODE
  (Show it again any time with:  sudo tfpanel setup-token.
   If it says "already finished", just sign in.)

  Later you can give the panel its own HTTPS address on the
  "Domains & HTTPS" page.
=====================================================================
EOF
