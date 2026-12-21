# 3. Every page, one by one

**By Anthony W. Ford, Jr. (Tony Ford) & AI Team** · [Back to all guides](README.md)

The menu on the left has the same pages on every screen. Big actions always show a **"Before you do this"** box first that says what will change and whether you can undo it. Nothing happens until you press the button in that box.

* [Home](#home) · [Forums](#forums) · [Apps](#apps) · [Domains and HTTPS](#domains-and-https) · [Security](#security) · [Undo changes](#undo-changes)
* [Updates](#updates) · [Files](#files) · [Backups](#backups) · [R2 Storage](#r2-storage) · [Logs](#logs) · [My Account](#my-account)

---

## Home

<img src="screenshots/04-home.png" alt="Home page" width="85%">

Your server at a glance. The numbers update by themselves every few seconds.

* **Processor, Memory, Disk space, Traffic right now**: live meters, plus this month's traffic.
* **Services**: green means running. Forums, web server + HTTPS, firewall, brute-force blocker and SSH.
* **At a glance**: how long the server has been up, forums version, last backup, updates waiting, R2 storage used, the server's address.
* **Quick buttons**: Restart forums, Back up now, Check for updates, Restart web server, Restart server. The web server and server restarts ask you first: the web server blinks off for a second, a server restart takes about 2 minutes and everything comes back by itself.

## Forums

<img src="screenshots/05-forums.png" alt="Forums page" width="85%">

For Python Forums, the free forum software that comes with the panel.

* **Restart, Start, Stop** the forums.
* **Update the forums**: pick the new `PythonForums-…-source.zip` and press **Update forums**. A backup is made first. Posts, members and files stay as they are.
* **Latest forum messages**: the newest lines from the forums' log, for spotting problems.

## Apps

<img src="screenshots/06-apps.png" alt="Apps page" width="85%">

Apps you install with one button. Python Forums is the first; more arrive with panel updates. When you press **Install**, the panel:

* makes a locked-down user just for that app and puts it in `/srv/apps/<name>`,
* installs what it needs, starts it, and restarts it by itself if it ever stops,
* adds it to the nightly backups, Files, Logs and the Domains page.

Every app keeps its data in **SQLite**: one file, no database server to run or secure. **Remove** never deletes anything: it makes a backup and sets the folder aside. Making your own app: [APP-GUIDE.md](../APP-GUIDE.md).

## Domains and HTTPS

<img src="screenshots/07-domains-https.png" alt="Domains and HTTPS page" width="85%">

Type your domain, press **Save domains**, and the free HTTPS padlock (Let's Encrypt) is made and renewed by itself. **Check my DNS and padlocks** explains any problem in plain words. Full walk-through: [guide 4](4-DOMAINS-AND-HTTPS.md).

## Security

<img src="screenshots/08-security.png" alt="Security page" width="85%">

* **Firewall** on/off. SSH (22), web (80) and HTTPS (443) always stay open so you can't lock yourself out.
* **Brute-force blocker** on/off, with the list of who is **banned right now** and an **Unban** button for each.
* **Open or close a door (port)** for extra programs, and **block or unblock an IP address**.
* **Recent panel sign-in attempts**: who tried to sign in, from where, and whether it worked.

Firewall changes use **safe mode**: you get 90 seconds to press **Keep it**, or the change undoes itself. More in [guide 6](6-SECURITY-AND-UNDO.md).

## Undo changes

<img src="screenshots/09-undo.png" alt="Undo changes page" width="85%">

Before the panel changes the web server, domains, firewall or blocker, it saves how things were. **Undo last change** puts the last one back, or pick any saved point and press **Go back to this**. Your sites' posts, members and files are never touched here (that's what Backups are for). The newest 40 are kept.

## Updates

<img src="screenshots/10-updates.png" alt="Updates page" width="85%">

Keeps Ubuntu patched.

* **Check now** looks for updates.
* **Install security updates** (the important ones) or **Install all updates**. You watch the progress live on the page.
* **Automatic security updates**: on by default. Ubuntu installs security fixes by itself every day.

## Files

<img src="screenshots/11-files.png" alt="Files page" width="85%">

A file manager for your apps' files.

* Click folders to open them. **Download** any file, or click a text file to **edit** it in the browser.
* **Upload files here**: drag files onto the box or pick them.
* **New folder** and **Rename**.
* **Delete** sends things to the **Trash** first, so you can bring them back.

## Backups

<img src="screenshots/12-backups.png" alt="Backups page" width="85%">

* **Back up now**, then **Download**, copy **To R2**, or **Delete** any backup.
* **Put a backup back (restore)**: pick one and type `RESTORE` to confirm. A safety backup of what's there now is made first.
* **Add a backup file from your computer** to restore something you downloaded earlier.
* **Settings**: how many backups to keep on the server, and the Cloudflare R2 off-site copy.

Full walk-through: [guide 5](5-BACKUPS-AND-R2.md).

## R2 Storage

<img src="screenshots/13-r2-storage.png" alt="R2 Storage page" width="85%">

Your Cloudflare R2 bucket as a simple file manager: music, app downloads, anything. Drag files to upload, make folders, delete. The bar shows how much of your safety limit is used. Uploads stop before you'd go past Cloudflare's free 10 GB, so it stays free.

## Logs

<img src="screenshots/14-logs.png" alt="Logs page" width="85%">

What the server has been doing: **Forums, Panel, Web server, SSH sign-ins, Blocker, Updates, System warnings**, and **Panel activity** (every action anyone took in the panel). Choose how many lines and press **Refresh**.

## My Account

<img src="screenshots/15-my-account.png" alt="My Account page" width="85%">

* **Change password** (needs your current password and a phone code).
* **Recovery codes**: see how many are left and make a new set.
* **Sign me out after** 15, 30, 60, 120 or 240 minutes of no use.
* **Locked out?** reminds you of the commands in [guide 7](7-TROUBLESHOOTING.md#locked-out-of-the-panel).

---
[Next: 4. Domains and the free HTTPS padlock](4-DOMAINS-AND-HTTPS.md)
