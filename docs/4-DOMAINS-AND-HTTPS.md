# 4. Domains and the free HTTPS padlock

**By Anthony W. Ford, Jr. (Tony Ford) & AI Team** · [Back to all guides](README.md)

The panel uses **Caddy**, a web server that gets free HTTPS certificates from **Let's Encrypt** and renews them by itself. You never touch a certificate file.

<p align="center"><img src="screenshots/07-domains-https.png" alt="Domains and HTTPS page" width="80%"></p>

## Step 1: Point your domain at the server

Go to wherever your domain's DNS lives (your domain company, or Cloudflare) and add:

| Type | Name | Value |
|---|---|---|
| A | `@` (the domain itself) | your server's IP address |
| A | `www` | your server's IP address (optional) |

The **Domains & HTTPS** page shows your server's address in the "Before you start" box so you can copy it.

**On Cloudflare:** keep the cloud **grey ("DNS only")** for now. The padlock is made faster and more reliably that way. You can turn it orange in Step 4.

**IPv6 (AAAA records):** if your host gave the server an IPv6 address too, you can add an **AAAA** record with it for `@` and `www`. If your domain already has an old AAAA record pointing somewhere else, **delete it**. A wrong AAAA record is a common reason the padlock won't come.

DNS changes can take a few minutes (sometimes up to an hour) to spread.

## Step 2: Tell the panel

1. Open **Domains & HTTPS**.
2. Under **Main site address**, type your domains, one per line, for example:
   ```
   example.com
   www.example.com
   ```
3. Leave **Send www.example.com to example.com** ticked if you want one tidy address.
4. Optional: an **email for certificate notices** (Let's Encrypt only writes if something's wrong).
5. Press **Save domains**. A "Before you do this" box tells you what will change; confirm it.

The panel saves how things were first (see [Undo changes](6-SECURITY-AND-UNDO.md#undo-changes)), then updates the web server.

## Step 3: Check the padlock

Press **Check my DNS and padlocks**. For each domain you see:

* whether the domain **points to this server yet**, and
* whether its padlock is **Working** (with how many days until it renews by itself) or **Not yet**, with a plain-words tip saying why.

The tips the panel can show, and what they mean:

| The panel says | What to do |
|---|---|
| The domain's DNS isn't set up yet | Add the A record from Step 1, wait a few minutes, press Check again. |
| Another server answered for this domain | The A record points somewhere else, or the Cloudflare cloud went orange before the padlock was made. Make it grey, wait, check again. |
| Let's Encrypt couldn't reach this server | Make sure the firewall lets in web (80) and HTTPS (443) (it does unless you changed it) and that DNS points here. |
| Let's Encrypt says there were too many tries | Nothing is broken. It works again by itself later, usually within an hour. |
| The domain has a CAA record that doesn't allow Let's Encrypt | Remove that CAA record or add `letsencrypt.org` to it at your DNS company. |

## Step 4 (optional): Turn on Cloudflare's orange cloud

Once the padlock says **Working**:

1. In Cloudflare, turn the cloud **orange** for the domain.
2. In Cloudflare go to **SSL/TLS** and set the mode to **Full (strict)**.
3. In the panel, tick **This domain uses Cloudflare's orange cloud** and press **Save domains**.

Python Forums is already set up to read visitors' real addresses through the web server, so bans and logs still show the right people.

## Apps get their own addresses

Every other installed app gets its own address box on this page, named after the app. Type a domain or subdomain (like `gallery.example.com`), add its A record, save. It gets its own padlock the same way.

## Advanced: the main site's port

Under **Advanced: which program answers this address**. Left empty, the panel keeps the port that works now. Python Forums uses 8080. Only change it if you know your site runs on a different port.

## Custom rules (for experts)

Each site gets a **Custom rules** box at the bottom: extra Caddy rules like a redirect or a header. Panel updates never change them. If a rule is wrong, the web server refuses it and your site keeps working as before. They live in `/etc/caddy/extra/<domain>/custom.caddy`.

## Give the panel its own address (optional)

Normally you open the panel through the SSH tunnel. If you'd rather open it from any browser:

1. Add an A record for something like `panel.example.com`.
2. In **Reach this panel from the internet**, tick **Yes, give the panel its own web address**, type the address, press **Save domains**.

It gets HTTPS by itself and is protected by your password, phone code and the lockout.

**Strongly recommended, and free:** put **Cloudflare Access** in front of it so strangers can't even see the sign-in page:

1. Turn the panel address's cloud **orange** and tick **This address uses Cloudflare's orange cloud** in the panel.
2. In Cloudflare go to **Zero Trust → Access → Applications → Add an application → Self-hosted**.
3. Use your panel address, and make a policy that **allows only your own email**.

Now Cloudflare asks for a one-time email code before anyone reaches the panel.

---
[Next: 5. Backups and Cloudflare R2](5-BACKUPS-AND-R2.md)
