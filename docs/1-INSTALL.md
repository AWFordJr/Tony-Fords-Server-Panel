# 1. Install the panel

**By Anthony W. Ford, Jr. (Tony Ford) & AI Team** · [Back to all guides](README.md)

This guide takes you from a brand new server to a running panel. You type about five commands. Everything else is done for you.

## What you need

* A **dedicated server or VPS** running **Ubuntu 24.04 or 26.04**. A fresh, empty one is best. Other Linux systems are not supported (the installer stops and tells you).
* **Root access over SSH**. Your hosting company gives you the server's IP address and either a root password or a place to add an SSH key.
* About **1 GB of free memory** and a few GB of disk.
* A computer with a terminal: **PowerShell** on Windows 10/11, or **Terminal** on Mac and Linux. SSH is already built in to all of them.
* Optional: a **domain name**. You can add it later.

## Step 1: Make an SSH key (once, on your own computer)

An SSH key is much safer than a password. If you already have one, skip to Step 2.

Open PowerShell (Windows) or Terminal (Mac/Linux) and type:

```bash
ssh-keygen -t ed25519
```

Press **Enter** at each question to keep the defaults. You can type a passphrase for extra safety. This makes two files in your `.ssh` folder:

* `id_ed25519`: your **private key**. Never share it, never upload it anywhere. **Back it up** (a USB stick is fine). If you lose it, you lose SSH access.
* `id_ed25519.pub`: your **public key**. This one is safe to give to your server.

## Step 2: Put your key on the server

Many hosts have a box for your public key when you order or reinstall the server. If yours does, paste the contents of `id_ed25519.pub` there.

If your host gave you a root password instead, copy the key over yourself (you type the password one last time):

**Windows (PowerShell):**
```powershell
type $env:USERPROFILE\.ssh\id_ed25519.pub | ssh root@YOUR-SERVER-IP "mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys"
```

**Mac or Linux:**
```bash
ssh-copy-id root@YOUR-SERVER-IP
```

Test it: `ssh root@YOUR-SERVER-IP` should now log in without asking for the server password. Type `exit` to leave.

## Step 3: Copy the panel to the server

Download **TonyFordServerPanel-1.3.0.zip** from the [Releases page](https://github.com/AWFordJr/Tony-Fords-Server-Panel/releases/latest). Your browser most likely saved it in your **Downloads** folder. Go there in PowerShell or Terminal:

**Windows (PowerShell):**
```powershell
cd $HOME\Downloads
```

**Mac or Linux:**
```bash
cd ~/Downloads
```

**Optional: check the download is exactly right.** The Releases page has a file called `TonyFordServerPanel-1.3.0.zip.sha256` with a long code in it. Make the same code from your download and compare:

* Windows: `Get-FileHash .\TonyFordServerPanel-1.3.0.zip` (compare the Hash line; capital or small letters don't matter)
* Mac: `shasum -a 256 TonyFordServerPanel-1.3.0.zip`
* Linux: `sha256sum TonyFordServerPanel-1.3.0.zip`

If the codes match, the file is exactly the one that was released. Now copy it to the server:

```bash
scp TonyFordServerPanel-1.3.0.zip root@YOUR-SERVER-IP:/root/
```

## Step 4: Run the installer

Log in to the server and unzip it:

```bash
ssh root@YOUR-SERVER-IP
apt-get install -y unzip
unzip TonyFordServerPanel-1.3.0.zip
cd TonyFordServerPanel-1.3.0
```

Run the installer. Change the time zone to yours ([list of time zone names](https://en.wikipedia.org/wiki/List_of_tz_database_time_zones)):

```bash
sudo bash install.sh --timezone America/New_York
```

It takes a few minutes. It:

1. Installs Python, **Caddy** (web server with automatic HTTPS), **ufw** (firewall), **fail2ban** (brute-force blocker), **vnStat** (traffic counter) and automatic security updates. All from Ubuntu's own packages.
2. Makes two locked-down accounts: `tfpanel` runs the panel, `forums` runs Python Forums. **Neither is root.**
3. Turns on the firewall (SSH, web and HTTPS stay open), the blocker, automatic security updates and a nightly backup at 4:00 AM.
4. Installs **Python Forums** from the panel's app library (skip it with `--no-forums`).
5. Prints a **first-time setup code**. Write it down for the next guide.

When it finishes you'll see something like this:

```
=====================================================================
  Tony Ford's Server Panel is installed!
=====================================================================
  The panel is private: it only listens on this server (127.0.0.1:8090).

  To open it from your own computer, run this in PowerShell / Terminal:
      ssh -L 8090:127.0.0.1:8090 root@YOUR-SERVER-IP
  then open  http://localhost:8090  in your browser (keep SSH open).

  First-time setup code:  ************
=====================================================================
```

### Installer options

| Option | What it does |
|---|---|
| `--timezone Area/City` | Sets the server clock, so backups and logs use your local time. |
| `--no-forums` | Doesn't install Python Forums. You can install it later from the **Apps** page. |
| `--forums FILE.zip` | Installs a different Python Forums ZIP instead of the one in the library. |
| `--harden-ssh` | Turns off SSH password logins (keys only). It checks first and skips this if no SSH key is set up, so you can't lock yourself out. Recommended once Step 2 works. |

Running the installer again later is safe: it updates the panel and keeps every setting and site.

### Some hosts have a second firewall

The panel's firewall runs on the server itself. Some hosting companies also have their own firewall in their control page, in front of the server. If yours does, make sure it lets in **SSH (22)**, **web (80)** and **HTTPS (443)**, or websites and the free padlock won't work.

## Updating to a newer version later

Copy and unzip the new release the same way, then in its folder:

```bash
sudo bash update.sh
```

It saves the current version first, keeps every setting and site, and never touches your web server settings. If the new panel doesn't start, it puts the old one back by itself. To go back by hand:

```bash
sudo bash update.sh --undo
```

## Next

[2. First sign-in and the phone code](2-FIRST-SIGN-IN.md)
