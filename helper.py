#!/usr/bin/env python3
"""
Tony Ford's Server Panel - root helper.
Copyright (c) 2026 Anthony W. Ford, Jr. (Tony Ford) & AI Team. All rights reserved. Free to use and share unmodified. See LICENSE.txt.

The web panel runs as the unprivileged user "tfpanel". When it needs root, it runs
    sudo -n /usr/bin/python3 -I /opt/tfpanel/helper.py <action> [args...]
and this script decides whether the action is allowed. Only the actions listed in
ACTIONS exist, every argument is checked, and nothing here runs a shell string.
This file must stay owned by root and not writable by anyone else.

Every action prints one JSON object: {"ok": true/false, "out": "...", ...}
"""
import ipaddress
import json
import os
import pwd
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile

FORUMS_DIR = "/srv/pythonforums"
FORUMS_USER = "forums"
FORUMS_SERVICE = "pythonforums"
PANEL_USER = "tfpanel"
PANEL_DATA = "/var/lib/tfpanel"
BACKUP_DIR = "/var/backups/pythonforums"
INCOMING = os.path.join(PANEL_DATA, "incoming")
DOMAINS_JSON = os.path.join(PANEL_DATA, "domains.json")
CADDYFILE = "/etc/caddy/Caddyfile"
CADDY_EXTRA = "/etc/caddy/extra"            # extra routes per site: /etc/caddy/extra/<domain>/*.caddy
SNAP_DIR = "/var/backups/tfpanel-config"    # root-only: settings snapshots for the Undo page
SNAP_KEEP = 40
SAFE_UNIT = "tfpanel-safemode"              # firewall safe mode: undoes itself unless confirmed
SAFE_STATE = "/run/tfpanel-safemode.json"
SAFE_SECONDS = 90
CUSTOM_MAX = 20000
FORUMS_PORT = 8080                           # default port of the main site program (changeable on Domains)
PANEL_PORT = 8090
APPS_LIBRARY = "/opt/tfpanel/apps"          # root-owned: the apps the panel offers (app.json + package)
APPS_ROOT = "/srv/apps"                      # where other apps get installed
ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,29}$")
ARG_RE = re.compile(r"^[A-Za-z0-9._:/={}@+-]{1,120}$")
FILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
SERVICES = {"forums": FORUMS_SERVICE, "caddy": "caddy", "fail2ban": "fail2ban", "panel": "tfpanel",
            "ssh": "ssh"}
LOG_SOURCES = {"forums": ["-u", FORUMS_SERVICE], "panel": ["-u", "tfpanel"], "caddy": ["-u", "caddy"],
               "fail2ban": ["-u", "fail2ban"], "ssh": ["-u", "ssh"], "system": ["-p", "warning"],
               "kernel": ["-k"]}
ENV = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8",
       "DEBIAN_FRONTEND": "noninteractive"}
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")


def done(ok=True, out="", **extra):
    print(json.dumps(dict(ok=ok, out=out, **extra)))
    sys.exit(0 if ok else 1)


def run(cmd, timeout=120, input_text=None, user=None):
    if user:
        cmd = ["runuser", "-u", user, "--"] + cmd
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=ENV, input=input_text)
        return p.returncode, (p.stdout + p.stderr).strip()
    except FileNotFoundError:
        return 127, "Not installed: " + cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "Timed out: " + " ".join(cmd)


def stream(cmd, timeout=3600):
    """Long jobs: print output live (the panel shows it), then the JSON line."""
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=ENV)
    except FileNotFoundError:
        return 127
    start = time.time()
    for line in p.stdout:
        sys.stdout.write(line)
        sys.stdout.flush()
        if time.time() - start > timeout:
            p.kill()
            print("Stopped: took too long.")
            return 124
    return p.wait()


def need(args, n):
    if len(args) != n:
        done(False, "Wrong number of arguments.")


def safe_name(name):
    if not NAME_RE.match(name or "") or ".." in name:
        done(False, "Bad file name.")
    return name



# ----------------------------------------------------------------- apps (the panel's app library)
def load_app(app_id):
    """Read and check an app's app.json from the root-owned library. Returns a plain dict."""
    if not ID_RE.match(app_id or ""):
        done(False, "Bad app name.")
    path = os.path.join(APPS_LIBRARY, app_id, "app.json")
    try:
        with open(path) as f:
            m = json.load(f)
    except (OSError, ValueError):
        done(False, "That app isn't in the library.")
    if m.get("id") != app_id:
        done(False, "The app's id doesn't match its folder.")
    entry = str(m.get("entry", ""))
    args = [str(a) for a in m.get("args", [])]
    req = str(m.get("requirements", "") or "")
    data = str(m.get("data", "data") or "data")
    package = str(m.get("package", "") or "")
    upload = str(m.get("max_upload", "110MB"))
    if not FILE_RE.match(entry) or not entry.endswith(".py"):
        done(False, "The app's entry file name isn't allowed.")
    if len(args) > 20 or any(not ARG_RE.match(a) for a in args):
        done(False, "The app's start options aren't allowed.")
    for value in (req, package):
        if value and not FILE_RE.match(value):
            done(False, "A file name in the app's settings isn't allowed.")
    if not FILE_RE.match(data) or not re.match(r"^\d{1,4}MB$", upload):
        done(False, "The app's settings aren't allowed.")
    if app_id == "pythonforums":
        a = dict(dir=FORUMS_DIR, user=FORUMS_USER, group=FORUMS_USER, service=FORUMS_SERVICE, port=FORUMS_PORT,
                 prefix="forums")
    else:
        try:
            port = int(m.get("port", 0))
        except (TypeError, ValueError):
            port = 0
        if not 8100 <= port <= 8999:
            done(False, "Apps must use a port from 8100 to 8999.")
        # files belong to the app's own user, with the panel's group so the file manager can reach them
        a = dict(dir=os.path.join(APPS_ROOT, app_id), user="app-" + app_id, group=PANEL_USER,
                 service="tfapp-" + app_id, port=port, prefix=app_id)
    a.update(id=app_id, name=str(m.get("name", app_id))[:60], version=str(m.get("version", ""))[:20],
             entry=entry, args=[x.replace("{port}", str(a["port"])) for x in args], requirements=req,
             data=data, package=package, max_upload=upload,
             sqlite_proxy_setting=bool(m.get("sqlite_proxy_setting")) and app_id == "pythonforums")
    return a


def library_ids():
    try:
        return sorted(d for d in os.listdir(APPS_LIBRARY) if ID_RE.match(d) and
                      os.path.isfile(os.path.join(APPS_LIBRARY, d, "app.json")))
    except OSError:
        return []


def app_installed(a):
    return os.path.isfile(os.path.join(a["dir"], a["entry"]))


def installed_version(a):
    try:
        with open(os.path.join(a["dir"], ".tfapp-version")) as f:
            return f.read().strip()[:20]
    except OSError:
        return ""


def app_data(a):
    return os.path.join(a["dir"], a["data"])


UNIT = """[Unit]
Description={name} (installed by Tony Ford's Server Panel)
After=network-online.target
Wants=network-online.target

[Service]
User={user}
Group={user}
WorkingDirectory={dir}
ExecStart={dir}/.venv/bin/python {dir}/{entry}{args}
UMask=0007
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths={dir}
ProtectKernelTunables=true
ProtectControlGroups=true

[Install]
WantedBy=multi-user.target
"""


def write_unit(a):
    text = UNIT.format(name=a["name"].replace("\n", " "), user=a["user"], dir=a["dir"], entry=a["entry"],
                       args="".join(" " + x for x in a["args"]))
    path = "/etc/systemd/system/%s.service" % a["service"]
    old = ""
    if os.path.exists(path):
        with open(path) as f:
            old = f.read()
    if old != text:
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, 0o644)
        run(["systemctl", "daemon-reload"])


def ensure_user(a):
    """Each app runs as its own locked-down user."""
    if run(["id", "-u", a["user"]])[0] != 0:
        run(["useradd", "--system", "--home-dir", a["dir"], "--shell", "/usr/sbin/nologin", a["user"]])


def a_apps_status(args):
    need(args, 0)
    res = []
    for app_id in library_ids():
        a = load_app(app_id)
        inst = app_installed(a)
        res.append({"id": app_id, "installed": inst, "version": installed_version(a) if inst else "",
                    "state": unit_state(a["service"]) if inst else "not installed", "port": a["port"],
                    "prefix": a["prefix"], "dir": a["dir"], "data": a["data"]})
    done(True, "", apps=res)


# ----------------------------------------------------------------- services
def unit_state(unit):
    _, active = run(["systemctl", "is-active", unit])
    active = active.splitlines()[0] if active else "unknown"
    if active != "active" and unit == "ssh":
        # Newer Ubuntu starts SSH on demand through ssh.socket, which counts as running.
        _, sock = run(["systemctl", "is-active", "ssh.socket"])
        if sock.startswith("active"):
            return "active"
    return active


def a_service(args):
    need(args, 2)
    verb, key = args
    if verb not in ("start", "stop", "restart", "status", "enable", "disable"):
        done(False, "Not allowed.")
    if key.startswith("app:"):
        a = load_app(key[4:])
        if not app_installed(a):
            done(False, "%s isn't installed." % a["name"])
        unit = a["service"]
        if verb == "status":
            active = unit_state(unit)
            done(True, active, active=active)
        code, out = run(["systemctl", verb, unit], timeout=90)
        done(code == 0, out or ("Done: %s %s" % (verb, a["name"])))
    if key not in SERVICES:
        done(False, "Not allowed.")
    if key == "panel" and verb in ("stop", "disable"):
        done(False, "The panel can't switch itself off from the panel.")
    if key == "ssh" and verb not in ("status", "restart"):
        done(False, "SSH can only be restarted, never stopped, so you can't get locked out.")
    unit = SERVICES[key]
    if verb == "status":
        active = unit_state(unit)
        _, enabled = run(["systemctl", "is-enabled", unit])
        done(True, active, active=active, enabled=enabled)
    code, out = run(["systemctl", verb, unit], timeout=90)
    if key == "panel" and verb == "restart":
        done(True, "Panel restarting.")
    done(code == 0, out or ("Done: %s %s" % (verb, key)))


def a_status_all(args):
    res = {}
    for key, unit in SERVICES.items():
        res[key] = unit_state(unit)
    code, out = run(["ufw", "status"])
    res["ufw"] = "active" if "Status: active" in out else ("inactive" if code == 0 else "missing")
    res["reboot_required"] = os.path.exists("/var/run/reboot-required")
    done(True, "", services=res)


def a_reboot(args):
    need(args, 0)
    subprocess.Popen(["systemd-run", "--on-active=5", "systemctl", "reboot"], env=ENV)
    done(True, "The server will restart in a few seconds. Give it about 2 minutes.")


# ----------------------------------------------------------------- logs
def a_logs(args):
    need(args, 2)
    src, lines = args
    extra = None
    if src.startswith("app:"):
        extra = ["-u", load_app(src[4:])["service"]]
    elif src not in LOG_SOURCES and src != "apt":
        done(False, "Unknown log.")
    try:
        n = max(10, min(int(lines), 2000))
    except ValueError:
        done(False, "Bad number.")
    if src == "apt":
        path = "/var/log/apt/history.log"
        if not os.path.exists(path):
            done(True, "No update history yet.")
        with open(path, errors="replace") as f:
            done(True, "".join(f.readlines()[-n:]))
    code, out = run(["journalctl", "--no-pager", "-o", "short-iso", "-n", str(n)] + (extra or LOG_SOURCES[src]))
    done(code == 0, out or "(empty)")


# ----------------------------------------------------------------- firewall
def ssh_port():
    port = "22"
    try:
        for name in ["/etc/ssh/sshd_config"] + ["/etc/ssh/sshd_config.d/" + f for f in
                                                 sorted(os.listdir("/etc/ssh/sshd_config.d"))]:
            with open(name) as f:
                for line in f:
                    m = re.match(r"\s*Port\s+(\d+)", line)
                    if m:
                        port = m.group(1)
    except OSError:
        pass
    return port


def a_ufw(args):
    if not args:
        done(False, "Missing action.")
    verb, rest = args[0], args[1:]
    if verb == "status":
        code, out = run(["ufw", "status", "numbered"])
        done(code == 0, out, ssh_port=ssh_port())
    if verb not in ("enable", "disable", "allow", "close", "block-ip", "unblock-ip"):
        done(False, "Not allowed.")
    snap = snapshot({"enable": "Before turning the firewall on", "disable": "Before turning the firewall off",
                     "allow": "Before opening port %s" % (rest[:1] or [""])[0],
                     "close": "Before closing port %s" % (rest[:1] or [""])[0],
                     "block-ip": "Before blocking %s" % (rest[:1] or [""])[0],
                     "unblock-ip": "Before unblocking %s" % (rest[:1] or [""])[0]}[verb], "firewall")
    global NO_SAFE
    if verb == "enable" and rest == ["nosafe"]:
        NO_SAFE, rest = True, []
    ufw_change(verb, rest, snap)


NO_SAFE = False      # the installer turns the firewall on with "ufw enable nosafe" (nobody is there to confirm)


def safe_done(code, out, snap):
    """Finish a firewall change: on success, arm safe mode so it undoes itself unless confirmed."""
    if code != 0:
        done(False, out)
    if NO_SAFE:
        done(True, out, safe_until=0, snap=snap)
    until = safe_arm(snap)
    done(True, out, safe_until=until or 0, snap=snap)


def ufw_change(verb, rest, snap):
    if verb == "enable":
        # Always keep SSH, web and HTTPS open first, so turning it on can't lock anyone out.
        for rule in (ssh_port() + "/tcp", "80/tcp", "443/tcp"):
            run(["ufw", "allow", rule])
        run(["ufw", "default", "deny", "incoming"])
        run(["ufw", "default", "allow", "outgoing"])
        code, out = run(["ufw", "--force", "enable"])
        safe_done(code, out, snap)
    if verb == "disable":
        code, out = run(["ufw", "disable"])
        safe_done(code, out, snap)
    if verb in ("allow", "close"):
        need(rest, 1)
        m = re.match(r"^(\d{1,5})/(tcp|udp)$", rest[0])
        if not m or not 1 <= int(m.group(1)) <= 65535:
            done(False, "Use a port like 25565/tcp.")
        if verb == "close" and m.group(1) in (ssh_port(), "80", "443"):
            done(False, "SSH, web (80) and HTTPS (443) stay open so the server stays reachable.")
        code, out = run(["ufw", "allow", rest[0]] if verb == "allow" else ["ufw", "delete", "allow", rest[0]])
        safe_done(code, out, snap)
    if verb == "block-ip":
        need(rest, 1)
        try:
            ip = ipaddress.ip_network(rest[0], strict=False)
        except ValueError:
            done(False, "That isn't an IP address.")
        code, out = run(["ufw", "insert", "1", "deny", "from", str(ip)])
        safe_done(code, out, snap)
    if verb == "unblock-ip":
        need(rest, 1)
        try:
            ip = ipaddress.ip_network(rest[0], strict=False)
        except ValueError:
            done(False, "That isn't an IP address.")
        code, out = run(["ufw", "delete", "deny", "from", str(ip)])
        safe_done(code, out, snap)
    done(False, "Not allowed.")


# ----------------------------------------------------------------- fail2ban
JAIL_FILE = "/etc/fail2ban/jail.d/tfpanel.local"
JAIL_TEXT = """# Written by Tony Ford's Server Panel
[DEFAULT]
bantime = 1h
findtime = 10m
maxretry = 5
banaction = ufw

[sshd]
enabled = true
backend = systemd
port = %s
"""


def a_f2b(args):
    if not args:
        done(False, "Missing action.")
    verb, rest = args[0], args[1:]
    if verb == "status":
        code, out = run(["fail2ban-client", "status", "sshd"])
        banned = []
        m = re.search(r"Banned IP list:\s*(.*)", out)
        if m:
            banned = m.group(1).split()
        done(True, out, banned=banned, running=code == 0)
    if verb in ("enable", "disable"):
        snapshot("Before turning the brute-force blocker " + ("on" if verb == "enable" else "off"), "blocker")
    if verb == "enable":
        os.makedirs(os.path.dirname(JAIL_FILE), exist_ok=True)
        with open(JAIL_FILE, "w") as f:
            f.write(JAIL_TEXT % ssh_port())
        run(["systemctl", "enable", "fail2ban"])
        code, out = run(["systemctl", "restart", "fail2ban"])
        done(code == 0, out or "Brute-force blocker is on.")
    if verb == "disable":
        code, out = run(["systemctl", "stop", "fail2ban"])
        run(["systemctl", "disable", "fail2ban"])
        done(code == 0, out or "Brute-force blocker is off.")
    if verb == "unban":
        need(rest, 1)
        try:
            ip = str(ipaddress.ip_address(rest[0]))
        except ValueError:
            done(False, "That isn't an IP address.")
        code, out = run(["fail2ban-client", "set", "sshd", "unbanip", ip])
        done(code == 0, out)
    done(False, "Not allowed.")


# ----------------------------------------------------------------- updates
def a_updates(args):
    if not args:
        done(False, "Missing action.")
    verb = args[0]
    if verb == "check":
        run(["apt-get", "update", "-q"], timeout=600)
        code, out = run(["apt", "list", "--upgradable"], timeout=120)
        pkgs = [l for l in out.splitlines() if "/" in l and "Listing" not in l]
        security = [l for l in pkgs if "-security" in l]
        done(True, "\n".join(pkgs), count=len(pkgs), security=len(security))
    if verb in ("security", "all"):
        print("Getting the latest package lists...", flush=True)
        stream(["apt-get", "update", "-q"], 900)
        if verb == "security":
            print("\nInstalling security updates...", flush=True)
            code = stream(["unattended-upgrade", "-v"], 3600)
        else:
            print("\nInstalling all updates...", flush=True)
            code = stream(["apt-get", "-y", "-q", "-o", "Dpkg::Options::=--force-confdef",
                           "-o", "Dpkg::Options::=--force-confold", "upgrade"], 3600)
        print()
        done(code == 0, "Finished." if code == 0 else "Finished with problems, see above.",
             reboot_required=os.path.exists("/var/run/reboot-required"))
    if verb in ("auto-on", "auto-off"):
        val = "1" if verb == "auto-on" else "0"
        with open("/etc/apt/apt.conf.d/20auto-upgrades", "w") as f:
            f.write('APT::Periodic::Update-Package-Lists "%s";\nAPT::Periodic::Unattended-Upgrade "%s";\n' % (val, val))
        done(True, "Automatic security updates are " + ("on." if val == "1" else "off."))
    if verb == "auto-status":
        on = False
        try:
            with open("/etc/apt/apt.conf.d/20auto-upgrades") as f:
                on = 'Unattended-Upgrade "1"' in f.read()
        except OSError:
            pass
        done(True, "", auto=on)
    done(False, "Not allowed.")


# ----------------------------------------------------------------- domains / caddy
def caddy_site(domains, upstream, cloudflare, redirect_www, max_size="110MB"):
    blocks = []
    main = list(domains)
    if redirect_www:
        for d in domains:
            if d.startswith("www.") and d[4:] in domains:
                main.remove(d)
                blocks.append("%s {\n\tredir https://%s{uri} permanent\n}\n" % (d, d[4:]))
    lines = ["%s {" % ", ".join(main), "\tencode zstd gzip",
             # Extra routes for this site (e.g. static /free pages) live in /etc/caddy/extra/<domain>/*.caddy
             "\timport /etc/caddy/extra/%s/*.caddy" % main[0],
             "\treverse_proxy 127.0.0.1:%d {" % upstream]
    if not cloudflare:
        lines.append("\t\theader_up -CF-Connecting-IP")
    lines += ["\t}",
              "\theader {",
              "\t\tStrict-Transport-Security \"max-age=31536000\"",
              "\t\tX-Content-Type-Options nosniff",
              "\t\tReferrer-Policy strict-origin-when-cross-origin",
              "\t\t-Server",
              "\t}",
              "\trequest_body {",
              "\t\tmax_size %s" % ("1GB" if upstream == PANEL_PORT else max_size),
              "\t}",
              "}", ""]
    return "\n".join(lines) + "\n" + "\n".join(blocks)


def load_cfg():
    try:
        with open(DOMAINS_JSON) as f:
            cfg = json.load(f)
    except (OSError, ValueError):
        return None
    return cfg if isinstance(cfg, dict) else None


def site_main(doms, redirect_www):
    """The address that names a site's block (www. is left out when it only redirects)."""
    main = list(doms)
    if redirect_www:
        main = [d for d in doms if not (d.startswith("www.") and d[4:] in doms)]
    return main[0]


def ensure_extra_dir(domain):
    # Caddy's import needs the folder to exist; an empty folder is fine.
    if DOMAIN_RE.match(domain):
        path = os.path.join(CADDY_EXTRA, domain)
        if not os.path.isdir(path):
            os.makedirs(path, exist_ok=True)
            os.chmod(path, 0o755)           # the web server runs as its own user and must read it
            os.chmod(CADDY_EXTRA, 0o755)


def port_in_caddyfile(domains):
    """Which port the current web server settings send the main site to (keeps hand-made changes)."""
    try:
        with open(CADDYFILE) as f:
            text = f.read()
    except OSError:
        return None
    for d in domains:
        m = re.search(r"(?m)^%s[ ,{][^\n]*\{(.*?)\n\}" % re.escape(d), text, re.S)
        if m:
            p = re.search(r"reverse_proxy\s+127\.0\.0\.1:(\d{2,5})", m.group(1))
            if p:
                return int(p.group(1))
    return None


def port_ok(port):
    return isinstance(port, int) and 1024 <= port <= 65535 and port != PANEL_PORT and port != 2019


def forums_port(cfg):
    site = cfg.get("forums") or {}
    try:
        port = int(site.get("port") or 0)
    except (TypeError, ValueError):
        port = 0
    if port_ok(port):
        return port
    found = port_in_caddyfile([str(d).strip().lower() for d in site.get("domains", [])])
    return found if found and port_ok(found) else FORUMS_PORT


def a_domains_info(args):
    need(args, 0)
    cfg = load_cfg() or {}
    done(True, "", forums_port=forums_port(cfg))


def a_domains_apply(args):
    need(args, 0)
    cfg = load_cfg()
    if cfg is None:
        done(False, "No domain settings saved yet.")
    snapshot("Before saving domains", "web")
    ok, msg, text = write_caddy(cfg)
    if not ok:
        done(False, msg)
    done(True, msg, caddyfile=text)


def write_caddy(cfg):
    """Build the Caddyfile from the saved settings, check it, switch to it, and go back if it fails.
    Returns (ok, message, text)."""
    email = str(cfg.get("email", "")).strip()
    if email and not EMAIL_RE.match(email):
        done(False, "That email address doesn't look right.")
    out = ["# Written by Tony Ford's Server Panel. Change domains in the panel, not here.", "{"]
    if email:
        out.append("\temail " + email)
    out += ["\tadmin localhost:2019", "}", ""]
    sites = 0
    main_port = forums_port(cfg)
    for key, upstream in (("forums", main_port), ("panel", PANEL_PORT)):
        site = cfg.get(key) or {}
        doms = [str(d).strip().lower().rstrip(".") for d in site.get("domains", []) if str(d).strip()]
        if not doms:
            continue
        for d in doms:
            if not DOMAIN_RE.match(d):
                done(False, "Not a valid domain: %s" % d[:80])
        redirect_www = key == "forums" and bool(site.get("redirect_www"))
        ensure_extra_dir(site_main(doms[:10], redirect_www))
        out.append(caddy_site(doms[:10], upstream, bool(site.get("cloudflare")), redirect_www))
        sites += 1
    for app_id, site in sorted((cfg.get("apps") or {}).items()):
        if app_id == "pythonforums" or not isinstance(site, dict) or not ID_RE.match(app_id):
            continue
        if not os.path.isfile(os.path.join(APPS_LIBRARY, app_id, "app.json")):
            continue
        a = load_app(app_id)
        doms = [str(d).strip().lower().rstrip(".") for d in site.get("domains", []) if str(d).strip()]
        if not doms or not app_installed(a):
            continue
        for d in doms:
            if not DOMAIN_RE.match(d):
                done(False, "Not a valid domain: %s" % d[:80])
        ensure_extra_dir(site_main(doms[:10], True))
        out.append(caddy_site(doms[:10], a["port"], bool(site.get("cloudflare")), True, a["max_upload"]))
        sites += 1
    if not sites:
        out.append(":80 {\n\trespond \"Server is running. No domain set up yet.\" 200\n}\n")
    text = "\n".join(out)
    tmp = CADDYFILE + ".new"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o644)        # Caddy runs as its own user and must be able to read it
    code, msg = run(["caddy", "validate", "--adapter", "caddyfile", "--config", tmp])
    if code != 0:
        os.remove(tmp)
        return False, "The web server didn't accept these settings, so nothing was changed.\n" + \
            caddy_plain(msg), text
    if os.path.exists(CADDYFILE):
        shutil.copy2(CADDYFILE, CADDYFILE + ".previous")
    os.replace(tmp, CADDYFILE)
    code, msg = run(["systemctl", "reload", "caddy"], timeout=60)
    if code != 0:
        code, msg = run(["systemctl", "restart", "caddy"], timeout=60)
    if code != 0 and os.path.exists(CADDYFILE + ".previous"):
        shutil.copy2(CADDYFILE + ".previous", CADDYFILE)      # put the last working settings back
        run(["systemctl", "restart", "caddy"], timeout=60)
        return False, "The web server didn't accept that, so the previous settings were put back.\n" + \
            caddy_plain(msg), text
    if code != 0:
        return False, msg, text
    return True, "Saved. HTTPS certificates are requested automatically (can take a minute).", text


def caddy_plain(msg):
    """Turn a Caddy error into plain words, keeping the last useful line for experts."""
    m = msg or ""
    tips = []
    if "unrecognized directive" in m or "unknown directive" in m:
        tips.append("A rule uses a word the web server doesn't know. Check the spelling in Custom rules.")
    if "unexpected" in m and ("}" in m or "{" in m) or "Unexpected" in m:
        tips.append("A { or } is missing or extra in Custom rules.")
    if "ambiguous site definition" in m or "duplicate" in m:
        tips.append("The same address is used twice.")
    last = [l for l in m.strip().splitlines() if l.strip()][-1:] or [""]
    detail = re.sub(r"\s+", " ", last[0])[-300:]
    return ("\n".join(tips) + "\n" if tips else "") + ("Details: " + detail if detail else "")


# ----------------------------------------------------------------- backups
SQLITE_EXT = (".db", ".sqlite", ".sqlite3")
SQLITE_SIDE = ("-wal", "-shm", "-journal")
LABELS = ("manual", "daily", "before-restore", "before-update", "before-uninstall")


def skip_links(d, names):
    # links are skipped on purpose, so a planted link can't copy files from elsewhere
    return [n for n in names if os.path.islink(os.path.join(d, n)) or n.endswith(SQLITE_SIDE)]


def snapshot_sqlite(src_dir, dst_dir):
    """Copy every SQLite database with SQLite's own backup, so the copy is consistent while the app runs."""
    for root, dirs, files in os.walk(src_dir):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
        for f in files:
            p = os.path.join(root, f)
            if f.endswith(SQLITE_EXT) and not os.path.islink(p):
                out = os.path.join(dst_dir, os.path.relpath(p, src_dir))
                os.makedirs(os.path.dirname(out), exist_ok=True)
                try:
                    os.remove(out)
                except OSError:
                    pass
                try:
                    src = sqlite3.connect("file:%s?mode=ro" % p, uri=True, timeout=30)
                    dst = sqlite3.connect(out)
                    src.backup(dst)
                    dst.close()
                    src.close()
                except sqlite3.DatabaseError:
                    shutil.copy2(p, out)      # not really SQLite, a plain copy is fine


def make_backup(a, label="manual"):
    os.makedirs(BACKUP_DIR, exist_ok=True)
    data = app_data(a)
    if not os.path.isdir(data) or os.path.islink(data):
        done(False, "%s has no data folder yet (%s)." % (a["name"], data))
    stamp = time.strftime("%Y-%m-%d_%H-%M-%S")
    name = "%s-%s-%s.tar.gz" % (a["prefix"], stamp, label)
    path = os.path.join(BACKUP_DIR, name)
    with tempfile.TemporaryDirectory() as tmp:
        snap = os.path.join(tmp, "data")
        shutil.copytree(data, snap, symlinks=True, ignore=skip_links)
        snapshot_sqlite(data, snap)
        # The backup folder belongs to the panel user, so never write through a name it could have
        # planted: make a brand-new temp file, set its owner by file handle, then move it into place.
        fd, tmp_path = tempfile.mkstemp(dir=BACKUP_DIR, prefix=".part-")
        with os.fdopen(fd, "wb") as raw:
            with tarfile.open(fileobj=raw, mode="w:gz") as tar:
                tar.add(snap, arcname="data")
            pw = pwd.getpwnam(PANEL_USER)
            os.fchmod(raw.fileno(), 0o640)
            os.fchown(raw.fileno(), pw.pw_uid, pw.pw_gid)
    os.replace(tmp_path, path)
    return name


def a_backup(args):
    # backup [label]           -> Python Forums (older panel pages)
    # backup <app-id> <label>  -> any installed app
    app_id, label = ("pythonforums", args[0] if args else "manual") if len(args) < 2 else args[:2]
    if label not in LABELS:
        done(False, "Bad label.")
    a = load_app(app_id)
    name = make_backup(a, label)
    done(True, "Backup made: " + name, name=name, size=os.path.getsize(os.path.join(BACKUP_DIR, name)))


def safe_members(tar):
    for m in tar.getmembers():
        n = m.name
        if n.startswith("/") or ".." in n.split("/") or not (n == "data" or n.startswith("data/")):
            done(False, "This backup file has something unsafe in it, so it was not restored: %s" % n[:100])
        if not (m.isfile() or m.isdir()):
            done(False, "This backup file has links or devices in it, so it was not restored.")
    return tar.getmembers()


def a_restore(args):
    # restore <name>  (Python Forums)   or   restore <app-id> <name>
    if len(args) == 1:
        args = ["pythonforums"] + args
    need(args, 2)
    a = load_app(args[0])
    name = safe_name(args[1])
    path = os.path.join(BACKUP_DIR, name)
    if os.path.islink(path) or not os.path.isfile(path) or not name.endswith((".tar.gz", ".tgz")):
        done(False, "Backup not found.")
    if not app_installed(a):
        done(False, "Install %s first, then restore its backup." % a["name"])
    try:
        tar = tarfile.open(path, "r:gz")
        members = safe_members(tar)
    except tarfile.TarError:
        done(False, "That file isn't a working backup.")
    if a["id"] == "pythonforums" and not any(m.name == "data/forums.db" for m in members):
        done(False, "That backup has no forums database in it.")
    safety = make_backup(a, "before-restore") if os.path.isdir(app_data(a)) else "none (no data yet)"
    run(["systemctl", "stop", a["service"]], timeout=60)
    data = app_data(a)
    old = data + ".old-" + time.strftime("%Y%m%d%H%M%S")
    with tempfile.TemporaryDirectory(dir=a["dir"]) as tmp:
        tar.extractall(tmp, members=members, filter="data")
        tar.close()
        if os.path.isdir(data):
            os.rename(data, old)
        os.rename(os.path.join(tmp, "data"), data)
    run(["chown", "-R", "%s:%s" % (a["user"], a["group"]), data])
    os.chmod(data, 0o2750)
    run(["chmod", "-R", "u+rwX,g+rX,g-w,o-rwx", data])
    if os.path.isfile(os.path.join(data, "secret.key")):
        os.chmod(os.path.join(data, "secret.key"), 0o600)
    if os.path.isdir(old):
        shutil.rmtree(old, ignore_errors=True)
    code, out = run(["systemctl", "start", a["service"]], timeout=60)
    done(code == 0, "Restored %s. A safety copy of what was there before is saved as %s." % (name, safety))


# ----------------------------------------------------------------- app install / update / uninstall
SKIP_TOP = {".venv", "__pycache__"}


def install_files(a, zip_path):
    try:
        zf = zipfile.ZipFile(zip_path)
        names = zf.namelist()
    except (zipfile.BadZipFile, OSError):
        done(False, "That isn't a working ZIP file.")
    entry = a["entry"]
    roots = sorted((n[:-len(entry)] for n in names
                    if n.rsplit("/", 1)[-1] == entry and n.count("/") <= 1), key=len)
    if not roots:
        done(False, "That ZIP doesn't have %s in it, so it isn't a %s download." % (entry, a["name"]))
    root = roots[0]
    for n in names:
        if n.startswith("/") or ".." in n.split("/") or "\\" in n:
            done(False, "This ZIP has an unsafe file path in it, so it was not used.")
    base = a["dir"]
    os.makedirs(base, exist_ok=True)
    real_base = os.path.realpath(base)
    count = 0
    for info in zf.infolist():
        if not info.filename.startswith(root) or info.is_dir():
            continue
        rel = info.filename[len(root):]
        top = rel.split("/")[0]
        if not rel or top in SKIP_TOP or top == a["data"]:     # never overwrite people's data
            continue
        if (info.external_attr >> 16) & 0o170000 == 0o120000:  # symlink
            continue
        dest = os.path.join(base, rel)
        if not os.path.realpath(dest).startswith(real_base + os.sep):
            continue
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(dest), prefix=".part-")
        with zf.open(info) as src, os.fdopen(fd, "wb") as out:
            shutil.copyfileobj(src, out)
        os.replace(tmp_path, dest)
        count += 1
    zf.close()
    return count


def a_app_install(args):
    """app-install <id> [uploaded.zip]: install or update an app from the library (or an uploaded ZIP)."""
    if len(args) not in (1, 2):
        done(False, "Wrong number of arguments.")
    a = load_app(args[0])
    upload = None
    if len(args) == 2:
        name = safe_name(args[1])
        upload = os.path.join(INCOMING, name)
        if not name.endswith(".zip") or os.path.islink(upload) or not os.path.isfile(upload):
            done(False, "Upload not found.")
        zip_path, version = upload, "uploaded " + time.strftime("%m/%d/%Y")
    else:
        if not a["package"]:
            done(False, "This app has no package in the library yet.")
        zip_path, version = os.path.join(APPS_LIBRARY, a["id"], a["package"]), a["version"]
        if not os.path.isfile(zip_path):
            done(False, "The app's package file is missing from the library.")
    first = not app_installed(a)
    if not first and os.path.isdir(app_data(a)):
        print("Making a backup first...", flush=True)
        print("Backup made: " + make_backup(a, "before-update"), flush=True)
    ensure_user(a)
    print("Copying files...", flush=True)
    print("Copied %d files." % install_files(a, zip_path), flush=True)
    base, data = a["dir"], app_data(a)
    with open(os.path.join(base, ".tfapp-version"), "w") as f:
        f.write(version + "\n")
    if not os.path.isdir(data):
        os.makedirs(data)
        os.chmod(data, 0o2770)
    run(["chown", "-R", "%s:%s" % (a["user"], a["group"]), base])
    os.chmod(base, 0o2770)
    # code files: group may read/write (the panel's file manager); the data folder keeps its own modes.
    # "! -type l": never touch links, chmod would change whatever they point to.
    run(["find", base, "-path", data, "-prune", "-o", "!", "-type", "l", "-exec", "chmod",
         "u+rwX,g+rwX,o-rwx", "{}", "+"])
    run(["find", base, "-path", data, "-prune", "-o", "-type", "d", "-exec", "chmod", "g+s", "{}", "+"])
    venv = os.path.join(base, ".venv")
    if not os.path.exists(os.path.join(venv, "bin", "python")):
        print("Setting up Python for %s (first time takes a minute)..." % a["name"], flush=True)
        code, out = run(["python3", "-m", "venv", venv], user=a["user"], timeout=300)
        if out:
            print(out, flush=True)
    req = os.path.join(base, a["requirements"]) if a["requirements"] else ""
    if req and os.path.isfile(req):
        print("Installing what %s needs..." % a["name"], flush=True)
        code = stream(["runuser", "-u", a["user"], "--", os.path.join(venv, "bin", "pip"), "install", "-q",
                       "--disable-pip-version-check", "-r", req], 900)
        if code != 0:
            done(False, "Installing what %s needs failed. Your data wasn't touched." % a["name"])
    if upload:
        os.remove(upload)
    write_unit(a)
    run(["systemctl", "enable", a["service"]])
    code, out = run(["systemctl", "restart", a["service"]], timeout=90)
    if code == 0 and first and a["sqlite_proxy_setting"]:
        set_behind_proxy(a)
    word = "installed and started" if first else "updated and restarted"
    done(code == 0, "%s %s." % (a["name"], word) if code == 0 else out)


def a_forums_update(args):
    need(args, 1)
    a_app_install(["pythonforums", args[0]])


def a_app_uninstall(args):
    """Stops and removes an app, but deletes nothing: a backup is made and the folder is set aside."""
    need(args, 1)
    a = load_app(args[0])
    if not app_installed(a):
        done(False, "%s isn't installed." % a["name"])
    backup = make_backup(a, "before-uninstall") if os.path.isdir(app_data(a)) else "none"
    run(["systemctl", "disable", "--now", a["service"]], timeout=90)
    unit = "/etc/systemd/system/%s.service" % a["service"]
    if os.path.exists(unit):
        os.remove(unit)
    run(["systemctl", "daemon-reload"])
    kept = "%s.removed-%s" % (a["dir"], time.strftime("%Y%m%d-%H%M%S"))
    os.rename(a["dir"], kept)
    done(True, "%s was removed. Nothing was deleted: its files are kept in %s and its data is backed up as %s."
         % (a["name"], kept, backup))


PROXY_SCRIPT = """
import sqlite3, sys
c = sqlite3.connect(sys.argv[1], timeout=20)
c.execute("INSERT INTO settings(key, value) VALUES ('behind_proxy', '1') "
          "ON CONFLICT(key) DO UPDATE SET value = '1'")
c.commit()
"""


def set_behind_proxy(a):
    """The forums sit behind Caddy, so they must read the visitor's real address from Caddy.
    Without this every visitor looks like 127.0.0.1 and one ban would block everybody.
    Done once, on the first install. Runs as the forums user so file owners stay right."""
    db = os.path.join(app_data(a), "forums.db")
    for _ in range(20):
        if os.path.exists(db):
            break
        time.sleep(0.5)
    if os.path.exists(db) and not os.path.islink(db):
        run(["/usr/bin/python3", "-I", "-c", PROXY_SCRIPT, db], user=a["user"], timeout=30)


# ----------------------------------------------------------------- Undo: settings snapshots
# Before the panel changes the web server, the firewall or the blocker, it saves the settings files
# here. The Undo page can put any snapshot back. Only settings are saved, never site data.
SNAP_PARTS = {
    "web": [CADDYFILE, CADDY_EXTRA, DOMAINS_JSON],
    "firewall": ["/etc/ufw/user.rules", "/etc/ufw/user6.rules", "/etc/ufw/ufw.conf"],
    "blocker": [JAIL_FILE],
}
SNAP_RE = re.compile(r"^\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d-[0-9a-f]{6}\.tar\.gz$")


def ufw_active():
    code, out = run(["ufw", "status"])
    return "Status: active" in out


def snapshot(reason, *parts):
    """Save the settings for the named parts (default: all). Returns the snapshot's file name."""
    os.makedirs(SNAP_DIR, mode=0o700, exist_ok=True)
    os.chmod(SNAP_DIR, 0o700)
    parts = [p for p in (parts or SNAP_PARTS) if p in SNAP_PARTS]
    meta = {"reason": str(reason)[:120], "time": int(time.time()), "parts": parts,
            "ufw_active": ufw_active() if "firewall" in parts else None,
            "f2b_on": run(["systemctl", "is-active", "fail2ban"])[1].startswith("active")
            if "blocker" in parts else None}
    now = time.time()       # microseconds in the name keep snapshots made in the same second in order
    name = "%s-%06d.tar.gz" % (time.strftime("%Y-%m-%d_%H-%M-%S", time.localtime(now)), int(now % 1 * 1e6))
    while os.path.exists(os.path.join(SNAP_DIR, name)):
        now += 0.000001
        name = "%s-%06d.tar.gz" % (time.strftime("%Y-%m-%d_%H-%M-%S", time.localtime(now)), int(now % 1 * 1e6))
    path = os.path.join(SNAP_DIR, name)
    with tarfile.open(path, "w:gz") as tar:
        data = json.dumps(meta).encode()
        info = tarfile.TarInfo("meta.json")
        info.size, info.mtime = len(data), meta["time"]
        import io
        tar.addfile(info, io.BytesIO(data))
        for part in parts:
            for f in SNAP_PARTS[part]:
                if os.path.lexists(f) and not os.path.islink(f):
                    tar.add(f, arcname="files" + f, filter=lambda t: None if t.issym() or t.islnk() else t)
    os.chmod(path, 0o600)
    snaps = sorted(n for n in os.listdir(SNAP_DIR) if SNAP_RE.match(n))
    for old in snaps[:-SNAP_KEEP]:
        os.remove(os.path.join(SNAP_DIR, old))
    return name


def snap_meta(name):
    with tarfile.open(os.path.join(SNAP_DIR, name), "r:gz") as tar:
        f = tar.extractfile("meta.json")
        return json.loads(f.read().decode())


def a_undo_list(args):
    need(args, 0)
    res = []
    if os.path.isdir(SNAP_DIR):
        for n in sorted((n for n in os.listdir(SNAP_DIR) if SNAP_RE.match(n)), reverse=True):
            try:
                m = snap_meta(n)
            except (OSError, tarfile.TarError, ValueError, KeyError):
                continue
            res.append({"name": n, "reason": m.get("reason", ""), "time": m.get("time", 0),
                        "parts": m.get("parts", [])})
    done(True, "", snapshots=res)


def restore_snapshot(name, only=None):
    """Put the settings of a snapshot back and reload what uses them. Returns (ok, message)."""
    if not SNAP_RE.match(name or "") or not os.path.isfile(os.path.join(SNAP_DIR, name)):
        return False, "That snapshot isn't there any more."
    m = snap_meta(name)
    parts = [p for p in m.get("parts", []) if p in SNAP_PARTS and (only is None or p in only)]
    if not parts:
        return False, "Nothing to put back."
    allowed = {f for p in parts for f in SNAP_PARTS[p]}
    with tarfile.open(os.path.join(SNAP_DIR, name), "r:gz") as tar:
        members = []
        for t in tar.getmembers():
            if t.name == "meta.json":
                continue
            target = "/" + t.name[len("files/"):] if t.name.startswith("files/") else ""
            if not target or ".." in target.split("/") or not (t.isfile() or t.isdir()):
                continue
            if not any(target == a or target.startswith(a + "/") for a in allowed):
                continue
            members.append((t, target))
        if "web" in parts:
            # extra route folders: remove files that weren't there in the snapshot, so it matches exactly
            saved = {tg for t, tg in members if t.isfile()}
            for root, dirs, files in os.walk(CADDY_EXTRA):
                for f in files:
                    full = os.path.join(root, f)
                    if full not in saved and f.endswith(".caddy"):
                        os.rename(full, full + ".undone")
        for t, target in members:
            if t.isdir():
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            src = tar.extractfile(t)
            tmp = target + ".undo-tmp"
            with open(tmp, "wb") as out:
                shutil.copyfileobj(src, out)
            os.chmod(tmp, t.mode & 0o777)
            try:
                os.chown(tmp, t.uid, t.gid)
            except OSError:
                pass
            os.replace(tmp, target)
    msgs, ok = [], True
    if "web" in parts:
        code, out = run(["caddy", "validate", "--adapter", "caddyfile", "--config", CADDYFILE])
        if code == 0:
            code, out = run(["systemctl", "reload", "caddy"], timeout=60)
        msgs.append("Web server settings put back." if code == 0 else "Web server: " + caddy_plain(out))
        ok = ok and code == 0
    if "firewall" in parts:
        if m.get("ufw_active"):
            run(["ufw", "--force", "enable"])
            code, out = run(["ufw", "reload"])
        else:
            code, out = run(["ufw", "disable"])
        msgs.append("Firewall rules put back." if code == 0 else "Firewall: " + out[-300:])
        ok = ok and code == 0
    if "blocker" in parts:
        if m.get("f2b_on"):
            code, out = run(["systemctl", "restart", "fail2ban"])
        else:
            code, out = run(["systemctl", "stop", "fail2ban"])
        msgs.append("Brute-force blocker put back." if code == 0 else "Blocker: " + out[-300:])
        ok = ok and code == 0
    return ok, " ".join(msgs)


def a_undo(args):
    need(args, 1)
    name = args[0]
    if not SNAP_RE.match(name or ""):
        done(False, "Bad snapshot name.")
    try:
        meta = snap_meta(name)
    except (OSError, tarfile.TarError, ValueError, KeyError):
        done(False, "That snapshot isn't there any more.")
    safety = snapshot("Before undoing: %s" % meta.get("reason", ""), *meta.get("parts", []))
    ok, msg = restore_snapshot(name)
    done(ok, msg + (" (If you change your mind, the snapshot \"Before undoing\" puts it back.)" if ok else ""),
         safety=safety)


# ----------------------------------------------------------------- firewall safe mode
# A firewall change could cut off the owner's own connection. After every change, a timer is set:
# if nobody presses "Keep it" in the panel within SAFE_SECONDS, the old rules come back by themselves.
def safe_state():
    try:
        with open(SAFE_STATE) as f:
            st = json.load(f)
    except (OSError, ValueError):
        return None
    if st.get("until", 0) < time.time() - 5:
        return None
    return st


def safe_arm(snap):
    st = safe_state()
    if st:      # a change is already waiting: keep the OLDEST snapshot, so undo goes all the way back
        snap = st["snap"]
    run(["systemctl", "stop", SAFE_UNIT + ".timer"])
    run(["systemctl", "reset-failed", SAFE_UNIT + ".service", SAFE_UNIT + ".timer"])
    code, out = run(["systemd-run", "--unit=" + SAFE_UNIT, "--on-active=%ds" % SAFE_SECONDS,
                     "--timer-property=AccuracySec=1s", "/usr/bin/python3", "-I", os.path.abspath(__file__),
                     "safemode", "revert"])
    if code != 0:
        return None
    until = int(time.time()) + SAFE_SECONDS
    with open(SAFE_STATE, "w") as f:
        json.dump({"snap": snap, "until": until}, f)
    return until


def a_safemode(args):
    need(args, 1)
    verb = args[0]
    st = safe_state()
    if verb == "status":
        done(True, "", pending=bool(st), until=st["until"] if st else 0)
    if verb == "confirm":
        run(["systemctl", "stop", SAFE_UNIT + ".timer"])
        try:
            os.remove(SAFE_STATE)
        except OSError:
            pass
        done(True, "Kept. The firewall change stays.")
    if verb in ("revert", "revert-now"):
        run(["systemctl", "stop", SAFE_UNIT + ".timer"]) if verb == "revert-now" else None
        try:
            with open(SAFE_STATE) as f:
                st = json.load(f)
        except (OSError, ValueError):
            done(True, "Nothing waiting.")
        try:
            os.remove(SAFE_STATE)
        except OSError:
            pass
        ok, msg = restore_snapshot(st.get("snap", ""), only=["firewall"])
        with open("/var/log/tfpanel-safemode.log", "a") as f:
            f.write("%s %s: %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), verb, msg))
        done(ok, "The firewall change was undone. " + msg)
    done(False, "Not allowed.")


# ----------------------------------------------------------------- custom rules per site
def site_domains(cfg):
    """Every site block name the panel writes (for Custom rules)."""
    names = []
    f = cfg.get("forums") or {}
    if f.get("domains"):
        names.append(site_main([str(d).lower() for d in f["domains"][:10]], bool(f.get("redirect_www"))))
    for app_id, site in sorted((cfg.get("apps") or {}).items()):
        if isinstance(site, dict) and site.get("domains"):
            names.append(site_main([str(d).lower() for d in site["domains"][:10]], True))
    return [n for n in names if DOMAIN_RE.match(n)]


BAD_RULE = re.compile(r"(?im)^\s*(import|admin)\b|:2019\b|\{\$|\benv\.|\bexec\b")


def a_custom_rules(args):
    """custom-rules <domain> <incoming-file|->: save (or clear with -) a site's own web server rules."""
    need(args, 2)
    domain, src = args[0].lower(), args[1]
    cfg = load_cfg() or {}
    if domain not in site_domains(cfg):
        done(False, "That address isn't one of your sites. Save it on the Domains page first.")
    text = ""
    if src != "-":
        path = os.path.join(INCOMING, safe_name(src))
        if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > CUSTOM_MAX:
            done(False, "The rules are missing or too long (20,000 letters is the most).")
        with open(path, errors="replace") as f:
            text = f.read().replace("\r\n", "\n").strip()
        os.remove(path)
    if BAD_RULE.search(text):
        done(False, "For safety, custom rules can't use import, admin, exec, {$...} or port 2019.")
    snapshot("Before changing custom rules for %s" % domain, "web")
    ensure_extra_dir(domain)
    target = os.path.join(CADDY_EXTRA, domain, "custom.caddy")
    old = None
    if os.path.exists(target):
        with open(target) as f:
            old = f.read()
    if text:
        with open(target + ".tmp", "w") as f:
            f.write("# Custom rules for %s, made in Tony Ford's Server Panel. Panel updates never change this.\n"
                    % domain + text + "\n")
        os.chmod(target + ".tmp", 0o644)
        os.replace(target + ".tmp", target)
    elif os.path.exists(target):
        os.remove(target)
    ok, msg, _ = write_caddy(cfg)
    if not ok:      # put the old rules back, the site keeps working
        if old is None:
            if os.path.exists(target):
                os.remove(target)
        else:
            with open(target, "w") as f:
                f.write(old)
        write_caddy(cfg)
        done(False, msg)
    done(True, "Custom rules saved for %s." % domain if text else "Custom rules removed for %s." % domain)


# ----------------------------------------------------------------- HTTPS padlock status in plain words
CERT_ROOTS = ["/var/lib/caddy/.local/share/caddy/certificates"]
ACME_TIPS = [
    (r"NXDOMAIN|no valid A records|DNS problem|SERVFAIL|no such host",
     "The domain's DNS isn't set up yet, so Let's Encrypt can't find it. Add an A record that points to this "
     "server, wait a few minutes, then press Check again."),
    (r"rateLimited|too many (certificates|failed authorizations|new orders)",
     "Let's Encrypt says there were too many tries. It will work again by itself later (usually within an hour, "
     "sometimes up to a week). Nothing is broken."),
    (r"CAA",
     "The domain has a CAA record that doesn't allow Let's Encrypt. Remove it or add letsencrypt.org at your DNS "
     "company."),
    (r"Timeout during connect|connection refused|Connection refused|firewall|i/o timeout",
     "Let's Encrypt couldn't reach this server. Check that the firewall lets in web (80) and HTTPS (443), and "
     "that the DNS points to this server."),
    (r"unauthorized|Invalid response|404",
     "Another server answered for this domain. The DNS probably points somewhere else, or the Cloudflare cloud "
     "is orange before the padlock was made. Make it grey, wait a few minutes, then Check again."),
]


def cert_info(domain):
    for root in CERT_ROOTS:
        if not os.path.isdir(root):
            continue
        for issuer in os.listdir(root):
            crt = os.path.join(root, issuer, domain, domain + ".crt")
            if os.path.isfile(crt):
                try:
                    import ssl
                    info = ssl._ssl._test_decode_cert(crt)
                    end = time.mktime(time.strptime(info["notAfter"], "%b %d %H:%M:%S %Y %Z"))
                    return {"has": True, "days": int((end - time.time()) // 86400)}
                except Exception:
                    return {"has": True, "days": None}
    return {"has": False, "days": None}


def a_https_status(args):
    need(args, 0)
    cfg = load_cfg() or {}
    doms = []
    for key in ("forums", "panel"):
        doms += [str(d).lower() for d in (cfg.get(key) or {}).get("domains", [])]
    for site in (cfg.get("apps") or {}).values():
        if isinstance(site, dict):
            doms += [str(d).lower() for d in site.get("domains", [])]
    doms = [d for d in dict.fromkeys(doms) if DOMAIN_RE.match(d)][:40]
    _, log = run(["journalctl", "--no-pager", "-u", "caddy", "-n", "3000", "-o", "cat"], timeout=60)
    res = []
    for d in doms:
        info = cert_info(d)
        lines = [l for l in log.splitlines() if d in l and ("error" in l.lower() or "fail" in l.lower())]
        tip = ""
        if not info["has"] and lines:
            last = lines[-1]
            for pat, words in ACME_TIPS:
                if re.search(pat, last):
                    tip = words
                    break
            if not tip:
                tip = "The padlock isn't made yet. The web server's last message: " + \
                    re.sub(r"\s+", " ", last)[-200:]
        res.append({"domain": d, "has": info["has"], "days": info["days"], "tip": tip})
    done(True, "", sites=res)


ACTIONS = {"service": a_service, "status-all": a_status_all, "reboot": a_reboot, "logs": a_logs,
           "ufw": a_ufw, "f2b": a_f2b, "updates": a_updates, "domains-apply": a_domains_apply,
           "backup": a_backup, "restore": a_restore, "forums-update": a_forums_update,
           "apps-status": a_apps_status, "app-install": a_app_install, "app-uninstall": a_app_uninstall,
           "domains-info": a_domains_info, "undo-list": a_undo_list, "undo": a_undo, "safemode": a_safemode,
           "custom-rules": a_custom_rules, "https-status": a_https_status}

if __name__ == "__main__":
    if os.geteuid() != 0:
        done(False, "The helper must run as root (through sudo).")
    if len(sys.argv) < 2 or sys.argv[1] not in ACTIONS:
        done(False, "Unknown action.")
    os.umask(0o027)
    try:
        ACTIONS[sys.argv[1]](sys.argv[2:])
    except SystemExit:
        raise
    except Exception as e:  # never show a traceback to the web page
        done(False, "Something went wrong: %s" % type(e).__name__ + (": " + str(e)[:300] if str(e) else ""))
