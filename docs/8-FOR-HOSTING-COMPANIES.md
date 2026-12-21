# 8. For hosting companies

**By Anthony W. Ford, Jr. (Tony Ford) & AI Team** · [Back to all guides](README.md)

If you run servers for customers and want to offer them a simple, free panel, this page is for you.

## What your customers get

* A plain-words control panel for **Ubuntu 24.04 / 26.04** dedicated servers and VPS.
* Domains with **automatic Let's Encrypt HTTPS** (Caddy), firewall with **safe mode**, brute-force blocker with one-click unban, **Undo changes**, nightly backups with optional **Cloudflare R2** off-site copies, file manager, logs, Ubuntu updates, one-click apps, and two-factor sign-in.
* Big buttons, big text, light and dark look, works on a phone.
* **No license keys, no phone-home, no accounts, no tracking, no ads, no paid tiers.** Nothing in the panel contacts us.

## What it needs

| | |
|---|---|
| OS | Ubuntu 24.04 or 26.04 (fresh install recommended) |
| Memory | about 1 GB free |
| Disk | a few GB plus customers' sites and backups |
| Network | ports 22, 80, 443 reachable; outbound HTTPS for Ubuntu packages, PyPI and Let's Encrypt |
| Packages | installed by the installer from Ubuntu: python3, caddy, ufw, fail2ban, vnstat, unattended-upgrades |

## Installing it for a customer

The whole install is one command in the unzipped release folder:

```bash
sudo bash install.sh --timezone America/New_York
```

Add `--no-forums` if the customer doesn't want Python Forums. The installer prints a one-time **setup code**; the customer uses it on first sign-in to make their own account and phone code, so you never need to know their password. To show the code again later: `sudo tfpanel setup-token`.

The panel listens only on `127.0.0.1:8090`. Customers reach it through an SSH tunnel (`ssh -L 8090:127.0.0.1:8090 root@SERVER-IP`) or give it its own HTTPS address from the **Domains & HTTPS** page.

## What it changes on the server

* Creates the system users `tfpanel` and `forums` (plus one `app-<name>` user per installed app).
* Adds one sudoers rule: `tfpanel` may run `/usr/bin/python3 -I /opt/tfpanel/helper.py *` as root. The helper allows only a fixed list of actions and checks every value.
* Turns on ufw (22, 80, 443 open), fail2ban (sshd jail: 5 tries in 10 minutes, 1-hour ban) and unattended security upgrades.
* Installs services `tfpanel`, `pythonforums` / `tfapp-<name>`, and the `tfpanel-backup.timer` (4:00 AM).
* Writes the Caddy config for domains the customer adds.
* With `--harden-ssh` only: turns off SSH password logins (skipped automatically if no key is present).

## The license, in short

The panel is **freeware**, not open source. Full text: [LICENSE.txt](../LICENSE.txt).

* You **may** install it on as many servers as you like, and share exact, unchanged copies for free with the license and the "By Anthony W. Ford, Jr. (Tony Ford) & AI Team" credit included.
* You **may not** sell it, rent it, or charge money for it or for downloading it, alone or bundled; share changed copies; or remove the credit or license.

If you'd like to do something the license doesn't clearly cover (for example, a ready-made server image with the panel pre-installed), please ask first through [TonyFord.us](https://tonyford.us).

## Feedback and ideas

What would your customers want in a panel? Ideas are always welcome and help decide what gets built next. Coming up: adding websites (plain HTML or Python), redirects, password-locked sites, maintenance mode, subdomains with Cloudflare DNS, your own SSL certificates, and scheduled tasks.

---
[Back to all guides](README.md)
