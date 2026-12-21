# Making an App for Tony Ford's Server Panel

This guide is for anyone making an app for the panel's **Apps** page: Tony, Claude, ChatGPT, Grok, Gemini.
Follow it exactly and the app installs with one button.

---

## The rules

1. **Python web app.** It's started with `python <entry> <options>` and serves web pages itself
   (Flask + Waitress is what Python Forums uses and is recommended).
2. **SQLite only.** No MySQL, no PostgreSQL, no other database server. Put every database file in the
   app's data folder and end its name with `.db`, `.sqlite` or `.sqlite3` (so backups copy it safely).
3. **Listen only on `127.0.0.1`** at the port the panel gives it. The panel's web server (Caddy) puts
   HTTPS in front of it. Never listen on `0.0.0.0`.
4. **Everything people create goes in the data folder** (default `data/`): databases, uploads,
   settings, secret keys. Updates never touch that folder, and backups are made from it.
5. **Never write outside the app's own folder.** The app runs as its own locked-down user and the
   server blocks writes anywhere else.
6. **Works behind a proxy.** Read the visitor's address from `X-Forwarded-For` (last value) when the
   request comes from `127.0.0.1`. Otherwise every visitor looks the same.
7. **Uploads stay under 100 MB** each (the web server stops anything bigger than `max_upload`).
8. **No paid services, no tracking, no ads, no hidden downloads.** Pinned versions in `requirements.txt`.
9. Credits: "By Anthony W. Ford, Jr. (Tony Ford) & AI Team" in the footer, linking to TonyFord.us, like Python Forums.

---

## What the package looks like

A ZIP with one top folder:

```
MyPhotoGallery-1.0/
    gallery.py            <- the entry file (starts the app)
    requirements.txt      <- pinned, e.g. Flask==3.1.3  waitress==3.0.2
    templates/ ...
    static/ ...
    (no data/ folder needed - it's created on install)
```

And next to it, in the panel's library folder `apps/<id>/`, an `app.json`:

```json
{
  "id": "photogallery",
  "name": "My Photo Gallery",
  "version": "1.0",
  "by": "Tony Ford",
  "description": "Photo albums for your members. Uses SQLite.",
  "icon": "photo",
  "package": "MyPhotoGallery-1.0.zip",
  "entry": "gallery.py",
  "args": ["--host", "127.0.0.1", "--port", "{port}"],
  "requirements": "requirements.txt",
  "data": "data",
  "port": 8101,
  "max_upload": "100MB",
  "database": "sqlite",
  "first_run_note": "Optional: one line shown after install, like where to find a setup code."
}
```

| Field | Meaning |
|---|---|
| `id` | Short name: lowercase letters, numbers and dashes, 2 to 30 long. Must match the folder name. |
| `name`, `version`, `by`, `description` | Shown on the Apps page. |
| `icon` | `forums`, `photo`, or `apps`. |
| `package` | The ZIP file's name (in the same folder as app.json). |
| `entry` | The `.py` file that starts the app. It must be in the ZIP's top folder. |
| `args` | Start options. `{port}` is replaced with the port. Letters, numbers and `. _ : / = @ + -` only. |
| `requirements` | Pinned Python packages to install (optional). |
| `data` | The data folder name (default `data`). |
| `port` | A free port from **8100 to 8999**, different for each app. (8080 = forums, 8090 = panel.) |
| `max_upload` | Biggest upload, like `100MB`. |

Ports in use so far: **8101** = My Photo Gallery (reserved).

---

## How the app should start

```python
if __name__ == "__main__":
    import argparse
    from waitress import serve
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8101)
    args = ap.parse_args()
    serve(app, host=args.host, port=args.port, threads=8)
```

Find the data folder relative to the app's own file, never from the current folder or a fixed path:

```python
APP_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(APP_DIR, "data")
```

---

## What the panel does with it

* **Install:** makes a user `app-<id>`, copies the files to `/srv/apps/<id>/`, makes a Python
  environment, installs `requirements.txt`, and starts it as a service that restarts by itself.
* **Update:** makes a backup, copies the new files (the data folder is left alone), restarts.
* **Back up:** every night at 4 AM, plus a button. SQLite files are copied with SQLite's own
  backup, so the copy is good even while the app is running.
* **Domain:** set on the Domains & HTTPS page, with a free HTTPS certificate.
* **Remove:** makes a backup and sets the folder aside. Nothing is deleted.

---

## Checklist before sending in an app

- [ ] Runs with `python <entry> --host 127.0.0.1 --port 8101` and nothing else
- [ ] All data (databases, uploads, keys) in `data/`, SQLite only
- [ ] `requirements.txt` with exact versions
- [ ] Logins use hashed passwords; forms have CSRF protection; user text is escaped
- [ ] No hard-coded passwords, keys or personal paths
- [ ] Footer credit "By Anthony W. Ford, Jr. (Tony Ford) & AI Team" → TonyFord.us

Every app is reviewed (code, security, glitches) before it goes into the library.
