# 5. Backups and Cloudflare R2

**By Anthony W. Ford, Jr. (Tony Ford) & AI Team** · [Back to all guides](README.md)

<p align="center"><img src="screenshots/12-backups.png" alt="Backups page" width="80%"></p>

## What gets backed up, and when

* **Every night at 4:00 AM** (server time), every installed app is backed up by itself.
* **Before every update or restore**, a safety backup is made first.
* **Whenever you press Back up now.**

A backup is one `.tar.gz` file holding everything people made in that app: the SQLite database (copied safely while the app keeps running), uploads and settings. On the server, the backups of **every** app live in `/var/backups/pythonforums` (that folder name is from when the forums were the only app). Each file name starts with the app it belongs to, like `forums-2026-12-20_04-00-01.tar.gz`, and the Backups page shows which app each one is for.

The panel keeps the newest **14** backups of each app on the server. Change that under **Settings → Keep this many backups of each app on the server**.

## Download a copy to your own computer

Press **Download** next to any backup. Keeping one copy at home is the simplest protection there is.

## Put a backup back (restore)

1. Under **Put a backup back (restore)**, pick the backup.
2. Type `RESTORE` in the box (this stops accidents).
3. Press **Restore**.

A safety backup of what's there now is made first, so even a restore can be undone. Restores are checked for unsafe file paths before anything is written.

**Restoring a backup you downloaded earlier:** use **Add a backup file from your computer**, press **Add file**, then restore it like any other.

## Off-site copies with Cloudflare R2

If the whole server ever dies, backups on that same server die with it. **Cloudflare R2** keeps a copy somewhere else. R2 has a free tier; at the time of writing it's 10 GB of storage plus a generous number of monthly operations. Check [Cloudflare's R2 pricing page](https://www.cloudflare.com/products/r2/) for today's numbers.

### Set it up (once)

1. In Cloudflare, open **R2** and **create a bucket** (for example `my-server-backups`).
2. Go to **R2 → Manage API tokens → Create API token**. Choose **Object Read & Write** and limit it to that one bucket.
3. Copy the **Access Key ID**, the **Secret Access Key**, and your **Account ID**. (The secret is shown only once.)
4. In the panel's **Backups** page, under **Cloudflare R2 (off-site copy)**, fill in Account ID, Bucket name, Access Key ID and Secret Access Key.
5. Tick **Copy each nightly backup to R2**.
6. Press **Save settings**, then **Test R2**.

After saving, the secret box shows "saved (leave empty to keep)". The panel never shows the secret again.

### The hard stop that keeps it free

R2 bills you if you go past the free tier, so the panel refuses to:

* upload anything if the **whole bucket** (not just backups) would go past your **safety limit**: 9 GB by default, 9.5 GB at most;
* go past **900,000 upload/list operations** in a month (it pauses until the next month).

It also keeps only the newest **7** backups in R2 (you can change that). The line **"Using … of your 9.0 GB limit. Operations this month: … of 900,000 allowed"** shows where you stand.

## If the whole server is lost

This is what the R2 copies are for. Your posts, members, photos and uploads come back; the panel's own sign-in and settings start fresh.

1. **Get a new server** with Ubuntu 24.04 or 26.04 and install the panel ([guide 1](1-INSTALL.md)). Make your panel account again ([guide 2](2-FIRST-SIGN-IN.md)).
2. **Download your newest backup from R2.** In Cloudflare, open **R2**, click your bucket, open the **panel-backups** folder, click the newest file, and press **Download**. (Or download it from your own computer if you kept a copy.)
3. In the new panel, open **Backups**, use **Add a backup file from your computer**, pick that file, and press **Add file**.
4. Under **Put a backup back (restore)**, pick it, type `RESTORE`, and press **Restore**.
5. **Point your domain at the new server's address** (change the A record, [guide 4](4-DOMAINS-AND-HTTPS.md)), then type your domains on **Domains & HTTPS** and press **Save domains**. The padlock is made again by itself.
6. To keep copying backups to R2, fill in your R2 details on **Backups** again (make a new API token in Cloudflare if you didn't save the old one).

Tip: download a backup to your own computer once in a while too. Then even losing the server *and* the Cloudflare account still leaves you a copy.

## The R2 Storage page

<p align="center"><img src="screenshots/13-r2-storage.png" alt="R2 Storage page" width="80%"></p>

Once R2 is set up, **R2 Storage** turns your bucket into a simple file manager for anything you like: music, app downloads, pictures.

* **Upload here**: drag files onto the box (or pick them), then **Upload to R2**.
* **New folder**: type a name like `music` or `apps`.
* Click a folder to open it. **Top folder** takes you back. Nightly backups are in the **panel-backups** folder.
* **Delete** removes a file or a whole folder.

The same safety limit applies, so uploads stop before you'd be charged. If you want people to download those files from a web address, connect a custom domain to the bucket in Cloudflare's R2 settings.

<p align="center"><img src="screenshots/13b-r2-folder.png" alt="Inside a folder in R2 Storage" width="70%"></p>

---
[Next: 6. Security, safe mode and Undo](6-SECURITY-AND-UNDO.md)
