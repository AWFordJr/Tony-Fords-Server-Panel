# 7. Fixing problems

**By Anthony W. Ford, Jr. (Tony Ford) & AI Team** · [Back to all guides](README.md)

## Locked out of the panel

Log in to the server over SSH and use one of these:

```bash
sudo tfpanel reset-password YOURNAME    # set a new password
sudo tfpanel reset-2fa YOURNAME         # lost your phone AND your recovery codes: prints a new key for your app
sudo tfpanel setup-token                # show the first-time setup code again
```

* **Lost your phone but have a recovery code?** Type a recovery code in the 6-digit box on the sign-in page. Then make a new set on **My Account**.
* **"Too many wrong tries"?** Wait 15 minutes, then try again.
* **Phone code never works?** Check that your phone's clock is set to automatic. Codes depend on the time.

## The tunnel won't connect

| What you see | What to do |
|---|---|
| `Connection refused` or `timed out` | Check the server's IP address. Make sure the server is on (your host's control page). |
| `Permission denied (publickey)` | Your SSH key isn't on the server, or you're using a different computer. See [guide 1, Step 2](1-INSTALL.md#step-2-put-your-key-on-the-server). |
| `bind: Address already in use` | Another tunnel is already open (maybe in another window). Use that one, or close it first. |
| Browser says "can't reach localhost" | The tunnel window was closed. Open it again and leave it open. |
| You were banned by the blocker | Wait 1 hour, or use your host's web console to log in and run `sudo fail2ban-client unban YOUR-IP`. |

## The padlock (HTTPS) doesn't come

Press **Check my DNS and padlocks** on **Domains & HTTPS** and follow the tip it shows. The full list is in [guide 4](4-DOMAINS-AND-HTTPS.md#step-3-check-the-padlock). Nine times out of ten it's DNS not pointing at the server yet, or Cloudflare's cloud turned orange too early.

## A change broke something

* **Web server, domains, firewall or blocker setting:** open **Undo changes** and press **Undo last change**.
* **A firewall change cut you off:** wait 90 seconds. Safe mode undoes it by itself.
* **Site data (posts, members, files) went wrong:** **Backups → Put a backup back**.
* **A panel update misbehaves:** in the release folder on the server, run `sudo bash update.sh --undo`.

## The forums or an app won't start

1. **Logs → Forums** (or the app) shows the last messages. The error is usually in the last few lines.
2. Press **Restart** on the **Forums** or **Apps** page.
3. If the disk is full (see **Home → Disk space**), delete old backups or files you don't need.

## Where things live on the server

| What | Where |
|---|---|
| The panel | `/opt/tfpanel` |
| Panel settings and accounts (SQLite) | `/var/lib/tfpanel` |
| Python Forums | `/srv/pythonforums` |
| Other apps | `/srv/apps/<name>` |
| Backups | `/var/backups/pythonforums` |
| Undo snapshots | `/var/backups/tfpanel-config` |
| Previous panel version (from `update.sh`) | `/var/backups/tfpanel-previous` |
| Web server custom rules | `/etc/caddy/extra/<domain>/` |

Useful service names: `tfpanel` (the panel), `pythonforums` (the forums), `tfapp-<name>` (other apps), `caddy` (web server), `fail2ban` (blocker). For example `sudo systemctl status tfpanel`.

## Still stuck?

News, updates and new guides are posted at [TonyFord.us](https://tonyford.us) and on the [GitHub page](https://github.com/AWFordJr/Tony-Fords-Server-Panel). If you ever share a screenshot or a log with someone for help, **never include** your server's IP address, passwords, setup or recovery codes, SSH keys, or R2 keys.

---
[Next: 8. For hosting companies](8-FOR-HOSTING-COMPANIES.md)
