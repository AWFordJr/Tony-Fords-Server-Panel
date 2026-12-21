# Tony Ford's Server Panel: Guides

**By Anthony W. Ford, Jr. (Tony Ford) & AI Team**

A free, simple control panel for your own Ubuntu dedicated server or VPS. These guides walk you through it from a brand new server to everyday use. Every picture comes from the panel's demo mode, so none of them show a real server, address, password or key.

<p align="center"><img src="screenshots/04-home.png" alt="The Home page" width="80%"></p>

**Download:** the newest ZIP is on the [GitHub Releases page](https://github.com/AWFordJr/Tony-Fords-Server-Panel/releases/latest). These guides are also on the web at [tonyford.us/server-panel](https://tonyford.us/server-panel/).

## Start here

| Guide | What it covers | Time |
|---|---|---|
| [1. Install the panel](1-INSTALL.md) | What you need, getting onto your server, running the installer | 15 minutes |
| [2. First sign-in and the phone code](2-FIRST-SIGN-IN.md) | Opening the panel safely, making your account, two-factor sign-in, recovery codes | 5 minutes |
| [3. Every page, one by one](3-PAGE-BY-PAGE.md) | A tour of each page with a screenshot | Read as needed |
| [4. Domains and the free HTTPS padlock](4-DOMAINS-AND-HTTPS.md) | Pointing your domain at the server, Let's Encrypt, Cloudflare | 10 minutes |
| [5. Backups and Cloudflare R2](5-BACKUPS-AND-R2.md) | Nightly backups, restoring, free off-site copies with a hard stop | 10 minutes |
| [6. Security, safe mode and Undo](6-SECURITY-AND-UNDO.md) | Firewall, brute-force blocker, unbanning, undoing changes | Read once |
| [7. Fixing problems](7-TROUBLESHOOTING.md) | Locked out, padlock won't come, tunnel won't connect, and more | When needed |
| [8. For hosting companies](8-FOR-HOSTING-COMPANIES.md) | Offering the panel to your server customers | 5 minutes |

The older all-in-one guide is still here too: [PANEL-GUIDE.md](PANEL-GUIDE.md).

## The short version

```bash
# on a fresh Ubuntu 24.04 or 26.04 server, in the unzipped folder
sudo bash install.sh --timezone America/New_York
```

```bash
# on your own computer, then open http://localhost:8090
ssh -L 8090:127.0.0.1:8090 root@YOUR-SERVER-IP
```

Type the setup code the installer printed, pick a username and password, scan the phone code, save your recovery codes. Done.

## Free, for real

The panel is freeware: free to use on as many servers as you like, with no ads, no paid tiers, no accounts, no tracking and nothing to buy. It's a personal project made as a free gift. It is not open source; see [LICENSE.txt](../LICENSE.txt) for the simple rules.

---
Tony Ford's Server Panel 1.3.0 · By Anthony W. Ford, Jr. (Tony Ford) & AI Team · [TonyFord.us](https://tonyford.us)
