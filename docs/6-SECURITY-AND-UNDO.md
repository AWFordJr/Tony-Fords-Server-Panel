# 6. Security, safe mode and Undo

**By Anthony W. Ford, Jr. (Tony Ford) & AI Team** · [Back to all guides](README.md)

<p align="center"><img src="screenshots/08-security.png" alt="Security page" width="80%"></p>

## The firewall

The firewall (ufw) only lets in the "doors" (ports) you choose. Out of the box only three are open: **SSH (22)**, **web (80)** and **HTTPS (443)**. Those three can never be closed from the panel, so you can't lock yourself out by accident.

* **Turn off / Turn on**: the whole firewall. Leave it on.
* **Open or close a door (port)**: only needed for extra programs, like a game server. Type the port (`25565`, or `25565/udp`) and press **Open** or **Close**. The forums and apps need nothing extra.
* **Block an IP address**: type it, press **Block**. **Unblock** lets it back in.
* **Firewall rules** shows exactly what's allowed right now.

### Safe mode: you can't lock yourself out

After **any** firewall change, a box appears at the top of every page:

> **You just changed the firewall.** Can you see this page? Then everything still works. Press **Keep it**. If you do nothing, the change is undone by itself in 90 seconds, so you can never get locked out.

<p align="center"><img src="preview-firewall-safe-mode.png" alt="Safe mode box after a firewall change" width="75%"></p>

* Press **Keep it** if all is well.
* Press **Undo it now** to put it back straight away.
* If the change cut you off, just wait 90 seconds. The server undoes it by itself (this runs on the server, so it works even if your browser can't reach the panel anymore).

## The brute-force blocker

fail2ban watches SSH sign-ins. **5 wrong SSH passwords in 10 minutes = banned for 1 hour.**

* **Banned right now** lists every banned address, with an **Unban** button for each. Use it if you or a friend got banned by mistake.
* **Turn off / Turn on**: leave it on.

The panel's own sign-in has a separate lockout: 5 wrong tries pauses sign-in for 15 minutes. **Recent panel sign-in attempts** at the bottom of the page shows who tried, from which address, and whether it worked.

## Undo changes

<p align="center"><img src="screenshots/09-undo.png" alt="Undo changes page" width="80%"></p>

Before the panel changes the **web server, domains, firewall or brute-force blocker**, it saves a snapshot of how things were.

* **Undo last change** puts the most recent one back.
* **Every saved point** lists them all with when, what and why. Press **Go back to this** on any of them.
* The newest 40 are kept (in `/var/backups/tfpanel-config`).

Undo is for **settings**. It never touches your sites' posts, members or files. For those, use [Backups](5-BACKUPS-AND-R2.md).

## "Before you do this" boxes

Big actions (like restarting the server, saving domains or changing the firewall) first show a box that says in plain words what will change and whether you can undo it. Nothing happens until you confirm in that box.

<p align="center"><img src="preview-before-you-do-this.png" alt="A Before you do this box" width="75%"></p>

## How the panel keeps the server safe

* **Private by default.** The panel listens only on `127.0.0.1` (inside the server). You reach it through an SSH tunnel, or through Caddy with HTTPS if you choose to give it an address.
* **Never runs as root.** The panel runs as the `tfpanel` user. Its only root access is one rule: it may run `helper.py`, a small helper that allows a short list of actions and checks every value. It never runs typed-in commands.
* **Each app runs as its own locked-down user**, never root.
* **Strong sign-in**: scrypt-hashed password, 6-digit phone code (TOTP), one-time recovery codes, lockout after 5 wrong tries, automatic sign-out, protection against forged form posts, strict browser security headers.
* **Uploads and restores are checked** for unsafe file paths before anything is written.
* **Every action is logged** in **Logs → Panel activity**.
* **Automatic security updates** for Ubuntu are on from day one.

## Good habits

* Keep your SSH private key backed up somewhere safe, off the computer.
* Run the installer once with `--harden-ssh` after key login works, so SSH passwords are switched off.
* Download a backup to your own computer now and then.
* If you give the panel its own address, put Cloudflare Access in front of it ([guide 4](4-DOMAINS-AND-HTTPS.md#give-the-panel-its-own-address-optional)).

---
[Next: 7. Fixing problems](7-TROUBLESHOOTING.md)
