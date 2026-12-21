# 2. First sign-in and the phone code

**By Anthony W. Ford, Jr. (Tony Ford) & AI Team** · [Back to all guides](README.md)

## Why there's no web address yet

Out of the box the panel is **private**. It only listens inside your server, so nobody on the internet can even see its sign-in page. You reach it through an **SSH tunnel**: a private, encrypted line from your computer to the server, using the SSH key you already set up.

(Later, if you want, you can give the panel its own HTTPS address. See [guide 4](4-DOMAINS-AND-HTTPS.md#give-the-panel-its-own-address-optional).)

## Step 1: Open the tunnel

On your own computer, in PowerShell or Terminal:

```bash
ssh -L 8090:127.0.0.1:8090 root@YOUR-SERVER-IP
```

It logs you in to the server like normal. **Leave that window open** the whole time you use the panel. Closing it closes the tunnel.

Now open your browser and go to:

```
http://localhost:8090
```

**"Address already in use"?** Another program on your computer is already using 8090. Pick a different number for your side only, for example 8091:

```bash
ssh -L 8091:127.0.0.1:8090 root@YOUR-SERVER-IP
```

and go to `http://localhost:8091` instead. Nothing changes on the server.

> **Tip for Windows:** make a small `.bat` file on your desktop with that one `ssh` line in it. Double-click it, then open the browser. That's your "panel" button.

## Step 2: Make your account

<p align="center"><img src="screenshots/01-first-setup.png" alt="Welcome page" width="70%"></p>

1. **Setup code**: the code the installer printed. Lost it? On the server run `sudo tfpanel setup-token`.
2. **Username**: 3 to 32 letters or numbers, no spaces.
3. **Password**: at least 12 characters. A short sentence you'll remember is perfect.
4. Press **Next: phone code**.

## Step 3: Add the phone code (two-factor sign-in)

<p align="center"><img src="screenshots/02-phone-code-setup.png" alt="Phone code setup with QR square" width="70%"></p>

This keeps strangers out even if they somehow guess your password.

1. On your phone, open an authenticator app: **Google Authenticator**, **Microsoft Authenticator**, **Authy** or **2FAS** (all free).
2. Tap **+** and scan the square. Can't scan? Choose "enter a key" in the app and type the letters under the square.
3. Type the **6-digit code** the app shows and press **Finish**.

*(The square and key in this picture are from demo mode and don't open anything.)*

## Step 4: Save your recovery codes

<p align="center"><img src="screenshots/03-recovery-codes.png" alt="Recovery codes" width="70%"></p>

You get **8 recovery codes**. Each one lets you in **once** instead of the 6-digit code, if you ever lose your phone. Write them on paper or save them somewhere private. They are shown only this one time. (You can make a fresh set any time on **My Account**.)

Press **I saved them, go to my panel**. You're in.

## Signing in from now on

<p align="center"><img src="screenshots/17-sign-in.png" alt="Sign in" width="45%"> <img src="screenshots/18-sign-in-code.png" alt="Phone code" width="45%"></p>

1. Open the tunnel (Step 1).
2. Go to `http://localhost:8090`, type your username and password, press **Next**.
3. Type the 6-digit code from your phone (or one recovery code), press **Sign in**.

**Safety built in:**

* 5 wrong tries pauses sign-in for 15 minutes.
* You're signed out by yourself after a quiet time you choose on **My Account**.
* Passwords are stored scrambled (scrypt), never as plain text.

## Bigger text

The **A A A A** buttons at the top right of every page change the text size. The panel remembers your choice, and it follows your device's light or dark setting by itself.

The pages also fit a phone screen. The SSH tunnel is a computer thing, though: to use the panel from a phone, give it its own HTTPS address and put Cloudflare Access in front of it ([guide 4](4-DOMAINS-AND-HTTPS.md#give-the-panel-its-own-address-optional)), then open that address in your phone's browser.

<p align="center"><img src="screenshots/19-phone-sign-in.png" alt="Sign in on a phone" width="30%"></p>

## Next

[3. Every page, one by one](3-PAGE-BY-PAGE.md)
