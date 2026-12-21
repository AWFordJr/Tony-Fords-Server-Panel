# Tony Ford's Server Panel

**By Anthony W. Ford, Jr. (Tony Ford) & AI Team**

A free, simple control panel for your own **Ubuntu dedicated server or VPS**. Big buttons, big text, plain words. No license fees, no paid tiers, no ads, no nags: every button works.

**Free to use, not open source.** See [LICENSE.txt](LICENSE.txt).

<p align="center"><img src="docs/preview-dashboard.png" alt="Home page" width="90%"></p>

## Download

Get **TonyFordServerPanel-1.3.0.zip** from the [Releases page](https://github.com/AWFordJr/Tony-Fords-Server-Panel/releases/latest). The SHA-256 checksum is on the same page.

## What it does

- **Private by default.** The panel listens only inside your server. You open it through a safe SSH tunnel, with a password, a phone code (2FA) and a lockout.
- **Never runs as root.** Anything that needs root goes through a small checked helper that only allows a short list of actions.
- **Domains and free HTTPS.** Type a domain, press Save. The padlock (Let's Encrypt, through Caddy) is made and renewed by itself. Padlock problems are explained in plain words.
- **Firewall and brute-force blocker** with **safe mode**: after any firewall change you have 90 seconds to press "Keep it", or it undoes itself, so you can't lock yourself out.
- **Undo changes.** Before the panel changes the web server, domains, firewall or blocker, it saves how things were. One button puts it back.
- **"Before you do this" boxes** that say what will happen and whether you can undo it.
- **Apps** you install with one button (Python Forums first). Every app uses **SQLite**: one file, no database server.
- **Backups** every night, before every update, and to **Cloudflare R2** with a hard stop before the free limit.
- **Files, Logs, Ubuntu updates, live server stats, Custom rules per site**, and **A A A A** text size buttons on every page.

<p align="center"><img src="docs/preview-firewall-safe-mode.png" alt="Firewall safe mode" width="45%"> <img src="docs/preview-undo.png" alt="Undo changes" width="45%"></p>
<p align="center"><img src="docs/preview-before-you-do-this.png" alt="Before you do this" width="45%"> <img src="docs/preview-domains-custom-rules.png" alt="Domains and custom rules" width="45%"></p>
<p align="center"><img src="docs/preview-apps.png" alt="Apps" width="45%"> <img src="docs/preview-backups.png" alt="Backups" width="45%"></p>

## Install (fresh Ubuntu 24.04 or 26.04)

Unzip the release on the server, then:

```bash
sudo bash install.sh --timezone America/New_York
```

Open it from your own computer:

```
ssh -L 8090:127.0.0.1:8090 root@YOUR-SERVER-IP
```

then go to **http://localhost:8090** and use the setup code the installer printed.

## Update an installed panel

```bash
sudo bash update.sh          # keeps every setting and site, doesn't touch the web server
sudo bash update.sh --undo   # puts the previous version back
```

**Step-by-step guides with screenshots:** [docs/README.md](docs/README.md), also on the web at [tonyford.us/server-panel](https://tonyford.us/server-panel/) (install, first sign-in, every page, domains and HTTPS, backups and R2, security, fixing problems, and a page for hosting companies). The older all-in-one guide: [docs/PANEL-GUIDE.md](docs/PANEL-GUIDE.md). Making an app for the panel: [APP-GUIDE.md](APP-GUIDE.md).

## Coming next

1.3.1: add websites (plain HTML or Python) with redirects, password lock and maintenance mode. 1.3.2: subdomains with Cloudflare DNS, your own SSL certificate, scheduled tasks.

---
Free forever. No ads, no tracking, no accounts with me. By Anthony W. Ford, Jr. (Tony Ford) & AI Team.
