# Tony Ford's Server Panel

A free, simple control panel for a server that runs **Python Forums**.
Big buttons, big text, and only what a forum server needs.

By Anthony W. Ford, Jr. (Tony Ford) & AI Team · [TonyFord.us](https://tonyford.us) · Freeware (see LICENSE.txt)

**New:** step-by-step guides with screenshots for every page are in [docs/README.md](README.md).

---

## What it does

| Page | What you can do |
|---|---|
| **Home** | See processor, memory, disk and traffic live, check which services are running, and use quick buttons. |
| **Forums** | Start, stop or restart the forums. Install or update them by picking the ZIP file. A backup is made first. |
| **Apps** | Our own apps, installed with one button (Python Forums now, My Photo Gallery next). Start, stop, update or remove each one. All use SQLite. |
| **Domains & HTTPS** | Type your domain and press Save. The free HTTPS padlock (Let's Encrypt) is set up and renewed by itself. "Check my DNS and padlocks" explains any padlock problem in plain words. Experts can add **Custom rules** per site that panel updates never wipe out. |
| **Security** | Turn the firewall and the brute-force blocker on or off, open or close ports, block an IP, unban someone. **Safe mode:** after any firewall change you have 90 seconds to press "Keep it", or the change undoes itself, so you can't lock yourself out. |
| **Undo changes** | Before the panel changes the web server, domains, firewall or blocker, it saves how things were. One button puts it back. |
| **Updates** | Check for Ubuntu updates, install security updates with one button, turn automatic updates on, restart the server. |
| **Files** | Browse, upload, edit, rename and delete the forums' files. Deleted files go to a Trash you can undo from. |
| **Backups** | Back up now, download, restore, and copy backups to Cloudflare R2 (with a hard 9 GB stop so it stays free). |
| **Logs** | Read the forums, panel, web server, SSH, blocker, update and system logs, plus a list of everything done in the panel. |
| **My Account** | Change your password, make new recovery codes, and choose when you get signed out. |

The **A A A A** buttons at the top right change the text size on every page.

Big actions show a **"Before you do this"** box first that says what will change and whether you can undo it.

### New in 1.3.0
* Undo changes page (settings snapshots, newest 40 kept in /var/backups/tfpanel-config).
* Firewall safe mode (90-second automatic undo unless you press Keep it).
* "Before you do this" boxes instead of pop-up windows.
* Custom rules per site (/etc/caddy/extra/&lt;domain&gt;/custom.caddy), checked by the web server before they're used.
* Extra route files in /etc/caddy/extra/&lt;domain&gt;/*.caddy are always kept (used for static pages like /free).
* The main site's port is a setting (Domains, Advanced). Left empty, the panel keeps the port that works now.
* Padlock problems explained in plain words.

---

## What you need

* A server with **Ubuntu 26.04 or 24.04** (a fresh one is best), root access over SSH.
* About 1 GB of free memory and a few GB of disk.
* A domain name if you want people to reach the forums (you can add it later).

---

## Install

Copy this folder to the server, then run:

```bash
sudo bash install.sh --timezone America/New_York
```

Python Forums is installed automatically from the panel's app library. Options:
`--forums FILE.zip` installs a different forums ZIP instead, `--no-forums` skips the forums.
Add `--harden-ssh` to switch SSH to key-only logins (it skips this if no SSH key is set up, so you can't get locked out).

The installer:

1. Installs Python, Caddy (web server + HTTPS), ufw (firewall), fail2ban (blocker), vnStat (traffic) and automatic security updates.
2. Makes two locked-down accounts: `forums` runs the forums, `tfpanel` runs the panel. **Neither is root.**
3. Sets up the services, a nightly backup at 4:00 AM, and turns on the firewall, the blocker and automatic security updates.
4. Prints a **setup code** for your first sign-in.

Running it again later updates the panel and keeps every setting.

---

## Open the panel

The panel is private: it only listens inside the server. You reach it through a safe SSH tunnel.

**On Windows (PowerShell) or Mac/Linux (Terminal):**

```
ssh -L 8090:127.0.0.1:8090 root@YOUR-SERVER-IP
```

Leave that window open, then go to **http://localhost:8090** in your browser.

Later you can give the panel its own web address (see "Reach the panel from anywhere").

### First sign-in

1. Type the setup code, pick a username and a password (12+ characters; a short sentence works great).
2. Scan the square with an authenticator app on your phone (Google Authenticator, Microsoft Authenticator, Authy or 2FAS) and type the 6-digit code.
3. Write down the 8 recovery codes. Each one lets you in once if you lose your phone.

---

## Point your domain at the server

At Cloudflare (or wherever your domain's DNS is):

1. Add an **A record**: name `@` (or `forums`), value = your server's IP address.
2. Add another for `www` if you want it.
3. Keep the cloud **grey (DNS only)** until the padlock works.
4. In the panel, go to **Domains & HTTPS**, type the domain(s), press **Save domains**.
5. Optional: then turn the cloud **orange**, set Cloudflare SSL to **Full (strict)**, and tick "uses Cloudflare's orange cloud" in the panel.

The forums sit behind the web server, so the panel switches on the forums' "I use Cloudflare Tunnel or another proxy"
setting for you when it installs them. Leave it on, or every visitor looks like the same address.

The **Check my DNS** button tells you if the domain points to the server yet.

When the forums are installed for the first time, they ask for their own install code. It's in
**Files → data → setup-token.txt**.

---

## Apps

The **Apps** page lists the apps that come with the panel. Press **Install** and the panel:

* makes a locked-down user just for that app and copies it to `/srv/apps/<name>`,
* installs what it needs, starts it, and restarts it by itself if it ever stops,
* adds it to the nightly backups, the file manager, the logs and the Domains page.

**Remove** never deletes anything: it makes a backup and sets the app's folder aside.
Every app uses **SQLite** (one database file, no database server to run or secure).
Want to make an app? See **APP-GUIDE.md**.

---

## Backups and Cloudflare R2

* A backup is made every night at 4:00 AM, and before every forums update or restore.
* The panel keeps the newest 14 on the server (you can change this).
* A backup is one `.tar.gz` file with the database (copied safely while the forums run), uploads and settings.

**To copy backups to R2:**

1. In Cloudflare, go to **R2**, create a bucket (for example `forum-backups`).
2. Go to **R2 → Manage API tokens → Create API token**, choose **Object Read & Write**, limit it to that bucket.
3. Copy the **Access Key ID**, **Secret Access Key**, and your **Account ID**.
4. In the panel's **Backups** page, fill those in, tick **Copy each nightly backup to R2**, press **Save settings**, then **Test R2**.

**The R2 hard limit:** R2 is free up to 10 GB and 1 million upload/list operations a month, and bills past that.
The panel counts **everything in the bucket** before each upload and refuses if it would go past your limit
(9 GB by default, 9.5 GB at most). It also pauses at 900,000 operations a month, and keeps only the newest 7 backups in R2.

---

## Reach the panel from anywhere (optional)

On **Domains & HTTPS**, tick **Yes, give the panel its own web address** and type something like `panel.yourdomain.com`
(add an A record for it first). It gets HTTPS automatically and is protected by your password, the phone code,
and a lockout after 5 wrong tries.

**Extra safety (recommended, free):** put **Cloudflare Access** in front of the panel address
(Cloudflare Zero Trust → Access → Applications → Self-hosted → your panel address → allow only your email).
Then strangers can't even see the sign-in page.

---

## Locked out?

Over SSH on the server:

```bash
sudo tfpanel reset-password YOURNAME    # new password
sudo tfpanel reset-2fa YOURNAME         # lost phone and recovery codes: prints a new key for your app
sudo tfpanel setup-token                # first-time setup code again
```

---

## How it keeps the server safe

* The panel runs as the `tfpanel` user, never as root.
* The only root access it has is one rule: it may run `helper.py`. The helper allows a short list of actions
  (start/stop services, firewall, blocker, updates, domains, backups, restore, forums update) and checks every value.
  It never runs typed-in commands.
* The panel listens only on `127.0.0.1` unless you give it a web address through Caddy (HTTPS).
* Password (scrypt-hashed) + 6-digit phone code (TOTP) + recovery codes, lockout after 5 wrong tries for 15 minutes,
  automatic sign-out, protection against forged form posts, and strict browser security headers.
* SSH, web (80) and HTTPS (443) can't be closed from the panel, so you can't lock yourself out by accident.
* Restores and forum updates are checked for unsafe file paths before anything is written.
* Every action is written to **Logs → Panel activity**.

---

## Other free panels

If you ever want something bigger, these are free and well known: **HestiaCP**, **CloudPanel**, **Webmin**.
This panel is smaller on purpose: it does exactly what a Python Forums server needs, in plain words.

---

## Files

| File | What it is |
|---|---|
| `install.sh` | The installer (run as root). |
| `panel.py` | The whole web panel: pages, look and logic in one file. |
| `helper.py` | The small root helper with the list of allowed actions. |
| `apps/` | The app library: each app's `app.json` and its ZIP. |
| `APP-GUIDE.md` | How to make an app for the Apps page. |
| `LICENSE.txt` | The freeware license. |

On the server: panel in `/opt/tfpanel`, panel data in `/var/lib/tfpanel`, forums in `/srv/pythonforums`,
other apps in `/srv/apps`, backups in `/var/backups/pythonforums`.

Tony Ford's Server Panel 1.3.0 · By Anthony W. Ford, Jr. (Tony Ford) & AI Team · TonyFord.us
