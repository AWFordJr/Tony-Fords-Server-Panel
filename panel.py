#!/usr/bin/env python3
"""
Tony Ford's Server Panel  -  a simple, free control panel for a Python Forums server.
Copyright (c) 2026 Anthony W. Ford, Jr. (Tony Ford) & AI Team (TonyFord.us). All rights reserved.
Free to use and to share unmodified. No reselling. See LICENSE.txt.

Run (the installer sets this up as a service):
    python panel.py serve                 web panel on http://127.0.0.1:8090
    python panel.py daily-backup          what the nightly timer runs
    python panel.py reset-password NAME   over SSH, if you are locked out
    python panel.py reset-2fa NAME        over SSH, if you lost your phone
    python panel.py setup-token           show the first-time setup code again

The panel itself never runs as root. Anything that needs root goes through helper.py,
which only allows a short list of checked actions (see that file).
"""
import base64
import datetime
import hashlib
import hmac
import http.client
import io
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET
from functools import wraps

from flask import (Flask, Response, abort, flash, g, jsonify, redirect, render_template, request,
                   send_file, session, url_for)
from jinja2 import DictLoader
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

VERSION = "1.3.0"
APP_DIR = os.path.dirname(os.path.abspath(__file__))
DEMO = os.environ.get("TFPANEL_DEMO") == "1"
DATA_DIR = os.environ.get("TFPANEL_DATA", "/var/lib/tfpanel")
FORUMS_DIR = os.environ.get("TFPANEL_FORUMS", "/srv/pythonforums")
BACKUP_DIR = os.environ.get("TFPANEL_BACKUPS", "/var/backups/pythonforums")
HELPER = os.environ.get("TFPANEL_HELPER", "/opt/tfpanel/helper.py")
APPS_LIBRARY = os.environ.get("TFPANEL_APPS", "/opt/tfpanel/apps")
DB_PATH = os.path.join(DATA_DIR, "panel.db")
INCOMING = os.path.join(DATA_DIR, "incoming")
TRASH = os.path.join(DATA_DIR, "trash")
DOMAINS_JSON = os.path.join(DATA_DIR, "domains.json")
R2_CAP_MAX_GB = 9.5          # never allow more than this, the R2 free tier is 10 GB
R2_CLASS_A_STOP = 900_000    # free tier is 1,000,000 Class A operations a month
PROTECTED = {"forums.py", "data", "data/forums.db", "data/secret.key", ".venv", "requirements.txt"}
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$")
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

app = Flask(__name__)
app.config.update(MAX_CONTENT_LENGTH=1024 * 1024 * 1024, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Strict", SESSION_COOKIE_NAME="tfpanel",
                  TEMPLATES_AUTO_RELOAD=False)


# ============================================================== database
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
    pw_hash TEXT NOT NULL, totp_secret TEXT, recovery TEXT DEFAULT '[]', pw_version INTEGER DEFAULT 1,
    created_at INTEGER);
CREATE TABLE IF NOT EXISTS settings (k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, ts INTEGER, username TEXT, ip TEXT, action TEXT);
CREATE TABLE IF NOT EXISTS attempts (id INTEGER PRIMARY KEY, ts INTEGER, ip TEXT, username TEXT, ok INTEGER);
"""


def db():
    if "db" not in g:
        g.db = connect()
    return g.db


def connect():
    c = sqlite3.connect(DB_PATH, timeout=15)
    c.row_factory = sqlite3.Row
    return c


@app.teardown_appcontext
def close_db(_exc):
    d = g.pop("db", None)
    if d is not None:
        d.close()


def init_db():
    os.makedirs(DATA_DIR, exist_ok=True)
    for d in (INCOMING, TRASH):
        os.makedirs(d, exist_ok=True)
    c = connect()
    c.executescript(SCHEMA)
    c.commit()
    c.close()
    try:
        os.chmod(DB_PATH, 0o600)
    except OSError:
        pass


def setting(k, default=""):
    row = db().execute("SELECT v FROM settings WHERE k=?", (k,)).fetchone()
    return row["v"] if row else default


def set_setting(k, v):
    db().execute("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))
    db().commit()


def audit(action):
    user = g.user["username"] if getattr(g, "user", None) else "-"
    db().execute("INSERT INTO audit(ts, username, ip, action) VALUES (?,?,?,?)",
                 (int(time.time()), user, client_ip(), action[:300]))
    db().execute("DELETE FROM audit WHERE id < (SELECT MAX(id) - 5000 FROM audit)")
    db().commit()


def secret_file(name, nbytes=32):
    path = os.path.join(DATA_DIR, name)
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_urlsafe(nbytes))
    with open(path) as f:
        return f.read().strip()


# ============================================================== 2FA (TOTP, RFC 6238)
def totp_new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp_at(secret, step):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF) % 1000000)


def totp_check(secret, code, user_id=None):
    code = re.sub(r"\D", "", code or "")
    if len(code) != 6 or not secret:
        return False
    now = int(time.time() // 30)
    for step in (now - 1, now, now + 1):
        if hmac.compare_digest(totp_at(secret, step), code):
            if user_id is not None:          # a code works only once
                key = "totp_last_%d" % user_id
                if int(setting(key, "0")) >= step:
                    return False
                set_setting(key, step)
            return True
    return False


def qr_svg(text):
    try:
        import segno
    except ImportError:
        return ""
    buf = io.BytesIO()
    segno.make(text, error="m").save(buf, kind="svg", scale=6, border=3, dark="#111", light="#fff",
                                     xmldecl=False, svgns=True)
    return Markup(buf.getvalue().decode())


def new_recovery_codes():
    codes = ["%s-%s" % (secrets.token_hex(3), secrets.token_hex(3)) for _ in range(8)]
    return codes, json.dumps([generate_password_hash(c) for c in codes])


# ============================================================== request helpers
def client_ip():
    ip = request.remote_addr or ""
    if ip in ("127.0.0.1", "::1"):      # behind our own Caddy: it sets X-Forwarded-For correctly
        fwd = request.headers.get("X-Forwarded-For", "").split(",")[-1].strip()
        ip = fwd or ip
    return ip[:64]


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


def current_user():
    uid = session.get("uid")
    if not uid:
        return None
    u = db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    if not u or session.get("pwv") != u["pw_version"]:
        return None
    timeout = int(setting("session_minutes", "30")) * 60
    if time.time() - session.get("last", 0) > timeout:
        return None
    return u


@app.before_request
def before():
    g.user = None
    if request.endpoint in ("static_css", "static_js", "favicon"):
        return
    if request.method == "POST":
        sent = request.form.get("csrf") or request.headers.get("X-CSRF", "")
        if not sent or not hmac.compare_digest(sent, session.get("csrf", "")):
            abort(400, "This page was open too long. Go back, refresh, and try again.")
    if not db().execute("SELECT 1 FROM users").fetchone():
        if request.endpoint not in ("setup", "setup_2fa"):
            return redirect(url_for("setup"))
        return
    g.user = current_user()
    if g.user:
        if not request.path.startswith("/api/"):
            session["last"] = time.time()
        else:
            # background refreshes count as activity only when the page is visible
            if request.headers.get("X-Active") == "1":
                session["last"] = time.time()
    elif request.endpoint not in ("login", "login_2fa", "setup", "setup_2fa", "textsize"):
        if session.get("uid"):
            session.clear()
            flash("You were signed out after being away for a while. Please sign in again.", "info")
        if request.path.startswith("/api/"):
            return jsonify(error="signed out"), 401
        return redirect(url_for("login"))


@app.after_request
def headers(resp):
    resp.headers["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; style-src 'self'; "
                                               "script-src 'self'; frame-ancestors 'none'; form-action 'self'; "
                                               "base-uri 'none'")
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Cache-Control"] = "no-store" if resp.mimetype == "text/html" else resp.headers.get(
        "Cache-Control", "no-store")
    return resp


def ensure_secure_cookie():
    # When reached through HTTPS (Caddy), only send the cookie over HTTPS.
    if request.headers.get("X-Forwarded-Proto") == "https":
        app.config["SESSION_COOKIE_SECURE"] = True


def login_required(f):
    @wraps(f)
    def wrap(*a, **kw):
        if not g.user:
            return redirect(url_for("login"))
        return f(*a, **kw)
    return wrap


def blocked(ip, username):
    since = int(time.time()) - 15 * 60
    by_ip = db().execute("SELECT COUNT(*) FROM attempts WHERE ip=? AND ok=0 AND ts>?", (ip, since)).fetchone()[0]
    by_user = db().execute("SELECT COUNT(*) FROM attempts WHERE username=? AND ok=0 AND ts>?",
                           (username, since)).fetchone()[0]
    return by_ip >= 5 or by_user >= 10


def record_attempt(username, ok):
    db().execute("INSERT INTO attempts(ts, ip, username, ok) VALUES (?,?,?,?)",
                 (int(time.time()), client_ip(), username[:40], 1 if ok else 0))
    db().execute("DELETE FROM attempts WHERE ts < ?", (int(time.time()) - 30 * 86400,))
    db().commit()


# ============================================================== root helper + background jobs
def helper(action, *args, timeout=300):
    """Run one allowed root action and return its JSON answer as a dict."""
    if DEMO:
        return demo_helper(action, *args)
    cmd = ["sudo", "-n", "/usr/bin/python3", "-I", HELPER, action] + [str(a) for a in args]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"ok": False, "out": "That took too long and was stopped."}
    lines = (p.stdout or "").strip().splitlines()
    try:
        res = json.loads(lines[-1])
        if len(lines) > 1:
            res["out"] = "\n".join(lines[:-1]) + ("\n" + res["out"] if res.get("out") else "")
        return res
    except (IndexError, ValueError):
        return {"ok": False, "out": ((p.stdout or "") + (p.stderr or "")).strip()[-2000:] or "No answer."}


JOBS = {}
JOB_LOCK = threading.Lock()


class Job:
    def __init__(self, title, action, args):
        self.id = secrets.token_urlsafe(8)
        self.title, self.action, self.args = title, action, args
        self.lines, self.done, self.ok, self.started = [], False, None, time.time()


def start_job(title, action, *args, after=None):
    """Long root actions (updates, forums install) run in the background; the page shows live output."""
    with JOB_LOCK:
        for j in JOBS.values():
            if not j.done and j.action == action:
                return j
        job = Job(title, action, [str(a) for a in args])
        JOBS[job.id] = job
        if len(JOBS) > 30:
            for k in sorted(JOBS, key=lambda k: JOBS[k].started)[:10]:
                if JOBS[k].done:
                    JOBS.pop(k, None)

    def worker():
        if DEMO:
            for line in demo_job_lines(action):
                job.lines.append(line)
                time.sleep(0.25)
            job.ok, job.done = True, True
            return
        cmd = ["sudo", "-n", "/usr/bin/python3", "-I", HELPER, action] + job.args
        last = ""
        try:
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            for line in p.stdout:
                line = line.rstrip("\n")
                if line.startswith("{") and line.endswith("}"):
                    last = line
                    continue
                job.lines.append(line)
                if len(job.lines) > 4000:
                    del job.lines[:1000]
            p.wait()
            res = json.loads(last) if last else {"ok": p.returncode == 0, "out": ""}
        except Exception as e:  # noqa
            res = {"ok": False, "out": "Could not run: %s" % e}
        if res.get("out"):
            job.lines.append(res["out"])
        job.ok, job.done = bool(res.get("ok")), True
        if after:
            try:
                after(job, res)
            except Exception:
                pass

    threading.Thread(target=worker, daemon=True).start()
    return job


# ============================================================== system stats (read straight from /proc)
_prev = {}


def cpu_percent():
    with open("/proc/stat") as f:
        parts = [int(x) for x in f.readline().split()[1:]]
    idle, total = parts[3] + (parts[4] if len(parts) > 4 else 0), sum(parts)
    last = _prev.get("cpu")
    _prev["cpu"] = (idle, total)
    if not last:
        time.sleep(0.25)
        return cpu_percent()
    di, dt = idle - last[0], total - last[1]
    return round(100 * (1 - di / dt), 1) if dt > 0 else 0.0


def meminfo():
    info = {}
    with open("/proc/meminfo") as f:
        for line in f:
            k, v = line.split(":", 1)
            info[k] = int(v.split()[0]) * 1024
    total, avail = info.get("MemTotal", 0), info.get("MemAvailable", 0)
    return {"total": total, "used": total - avail, "swap_total": info.get("SwapTotal", 0),
            "swap_used": info.get("SwapTotal", 0) - info.get("SwapFree", 0)}


def disk(path="/"):
    try:
        st = os.statvfs(path)
    except OSError:
        st = os.statvfs("/")
    total, free = st.f_blocks * st.f_frsize, st.f_bavail * st.f_frsize
    return {"total": total, "used": total - free, "free": free}


def network():
    rx = tx = 0
    with open("/proc/net/dev") as f:
        for line in f.readlines()[2:]:
            name, data = line.split(":", 1)
            name = name.strip()
            if name == "lo" or name.startswith(("docker", "veth", "br-", "virbr", "tun", "wg")):
                continue
            cols = data.split()
            rx, tx = rx + int(cols[0]), tx + int(cols[8])
    now = time.time()
    last = _prev.get("net")
    _prev["net"] = (now, rx, tx)
    rate_rx = rate_tx = 0
    if last and now > last[0]:
        rate_rx, rate_tx = (rx - last[1]) / (now - last[0]), (tx - last[2]) / (now - last[0])
    return {"rx": rx, "tx": tx, "rate_rx": max(rate_rx, 0), "rate_tx": max(rate_tx, 0)}


def month_traffic():
    try:
        p = subprocess.run(["vnstat", "--json", "m", "1"], capture_output=True, text=True, timeout=5)
        data = json.loads(p.stdout)
        m = data["interfaces"][0]["traffic"]["month"][-1]
        return {"rx": m["rx"], "tx": m["tx"]}
    except Exception:
        return None


def uptime():
    with open("/proc/uptime") as f:
        s = int(float(f.read().split()[0]))
    d, h, m = s // 86400, s % 86400 // 3600, s % 3600 // 60
    return ("%d day%s, " % (d, "" if d == 1 else "s") if d else "") + "%d hr %d min" % (h, m)


def stats():
    load = os.getloadavg()
    cores = os.cpu_count() or 1
    mem = meminfo()
    dk = disk("/")
    net = network()
    return {"cpu": cpu_percent(), "cores": cores, "load": [round(x, 2) for x in load],
            "mem": mem, "mem_pct": round(100 * mem["used"] / mem["total"], 1) if mem["total"] else 0,
            "disk": dk, "disk_pct": round(100 * dk["used"] / dk["total"], 1) if dk["total"] else 0,
            "net": net, "month": month_traffic(), "uptime": uptime(),
            "time": datetime.datetime.now().strftime("%I:%M:%S %p  %m/%d/%Y")}


def human(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return ("%d %s" if unit == "B" else "%.1f %s") % (n, unit)
        n /= 1024


app.jinja_env.filters["human"] = human
app.jinja_env.filters["when"] = lambda ts: datetime.datetime.fromtimestamp(int(ts)).strftime(
    "%m/%d/%Y %I:%M %p") if ts else "never"


def server_ips():
    ips = []
    try:
        out = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=3).stdout
        ips = [ip for ip in out.split() if not ip.startswith(("10.", "172.17.", "fe80"))]
    except Exception:
        pass
    return ips


SECRET_LOG_RE = re.compile(r"((?:setup|install)[ _-]?(?:code|token)\W{0,3}\s*)[A-Za-z0-9_-]{6,}", re.I)


def hide_secrets(text):
    return SECRET_LOG_RE.sub(lambda m: m.group(1) + "(hidden)", text or "")


def forums_version():
    try:
        with open(os.path.join(FORUMS_DIR, "forums.py"), errors="replace") as f:
            m = re.search(r'^VERSION\s*=\s*"([^"]+)"', f.read(), re.M)
            return m.group(1) if m else "unknown"
    except OSError:
        return None


# ============================================================== Cloudflare R2 (S3 API, signed by hand)
class R2Error(Exception):
    pass


def r2_conf():
    return {"account": setting("r2_account"), "bucket": setting("r2_bucket"),
            "key": setting("r2_key"), "secret": setting("r2_secret"),
            "cap_gb": min(float(setting("r2_cap_gb", "9") or 9), R2_CAP_MAX_GB),
            "keep": int(setting("r2_keep", "7") or 7), "auto": setting("r2_auto") == "1"}


def r2_count_op():
    month = time.strftime("%Y-%m")
    if setting("r2_month") != month:
        set_setting("r2_month", month)
        set_setting("r2_class_a", 0)
    n = int(setting("r2_class_a", "0")) + 1
    if n > R2_CLASS_A_STOP:
        raise R2Error("Paused: this month's free R2 operations are almost used up. It starts again next month.")
    set_setting("r2_class_a", n)


def r2_request(conf, method, key="", query=None, body=None, length=0, count=True):
    if not (conf["account"] and conf["bucket"] and conf["key"] and conf["secret"]):
        raise R2Error("R2 isn't set up yet.")
    if count and method in ("PUT", "GET") :
        r2_count_op()
    host = "%s.r2.cloudflarestorage.com" % conf["account"]
    path = "/" + urllib.parse.quote(conf["bucket"]) + ("/" + urllib.parse.quote(key, safe="/-_.~") if key else "")
    q = "&".join("%s=%s" % (urllib.parse.quote(k, safe="-_.~"), urllib.parse.quote(str(v), safe="-_.~"))
                 for k, v in sorted((query or {}).items()))
    now = datetime.datetime.now(datetime.timezone.utc)
    amz, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    if isinstance(body, bytes) or body is None:
        payload = hashlib.sha256(body or b"").hexdigest()
    else:                       # a file being streamed: R2 accepts an unsigned payload over HTTPS
        payload = "UNSIGNED-PAYLOAD"
    hdrs = {"host": host, "x-amz-content-sha256": payload, "x-amz-date": amz}
    signed = ";".join(sorted(hdrs))
    canon = "\n".join([method, path, q, "".join("%s:%s\n" % (k, hdrs[k]) for k in sorted(hdrs)), signed, payload])
    scope = "%s/auto/s3/aws4_request" % day
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(canon.encode()).hexdigest()])
    k = ("AWS4" + conf["secret"]).encode()
    for part in (day, "auto", "s3", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    hdrs["Authorization"] = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (
        conf["key"], scope, signed, sig)
    if body is not None:
        hdrs["Content-Length"] = str(length)
    conn = http.client.HTTPSConnection(host, timeout=120)
    try:
        conn.request(method, path + ("?" + q if q else ""), body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
    except OSError as e:
        raise R2Error("Couldn't reach R2: %s" % e)
    finally:
        conn.close()
    if resp.status >= 300:
        m = re.search(rb"<Message>(.*?)</Message>", data)
        raise R2Error("R2 said: %s (%d)" % (m.group(1).decode(errors="replace") if m else resp.reason, resp.status))
    return data


def r2_list(conf, prefix=""):
    """Every object in the bucket (so the 9 GB limit counts everything, not just backups)."""
    items, token = [], None
    while True:
        q = {"list-type": "2", "max-keys": "1000"}
        if prefix:
            q["prefix"] = prefix
        if token:
            q["continuation-token"] = token
        root = ET.fromstring(r2_request(conf, "GET", query=q))
        ns = {"s": root.tag.split("}")[0].strip("{")} if root.tag.startswith("{") else {}
        pre = "s:" if ns else ""
        for c in root.findall(pre + "Contents", ns):
            items.append({"key": c.findtext(pre + "Key", "", ns), "size": int(c.findtext(pre + "Size", "0", ns)),
                          "modified": c.findtext(pre + "LastModified", "", ns)})
        if root.findtext(pre + "IsTruncated", "false", ns) == "true":
            token = root.findtext(pre + "NextContinuationToken", "", ns)
            if len(items) > 200000:
                break
        else:
            break
    return items


def r2_upload_backup(conf, name):
    """Upload one backup, but only if the whole bucket stays under the hard limit. Returns a message."""
    path = os.path.join(BACKUP_DIR, name)
    size = os.path.getsize(path)
    items = r2_list(conf)
    used = sum(i["size"] for i in items)
    cap = conf["cap_gb"] * 1024 ** 3
    if used + size > cap:
        set_setting("r2_last", "Stopped: uploading would go over the %.1f GB safety limit (%s used)." % (
            conf["cap_gb"], human(used)))
        raise R2Error("Not uploaded: the bucket would go over the %.1f GB safety limit (%s used now). "
                      "Delete old files in R2 or lower what you keep." % (conf["cap_gb"], human(used)))
    with open(path, "rb") as f:
        r2_request(conf, "PUT", "panel-backups/" + name, body=f, length=size)
    # keep only the newest N backups in R2 (deleting is free)
    mine = sorted([i for i in items if i["key"].startswith("panel-backups/")] +
                  [{"key": "panel-backups/" + name, "size": size}], key=lambda i: i["key"], reverse=True)
    seen, removed = set(), 0
    for i in mine:
        if i["key"] in seen:
            continue
        seen.add(i["key"])
        if len(seen) > conf["keep"]:
            r2_request(conf, "DELETE", i["key"], count=False)
            removed += 1
    set_setting("r2_used", used + size)
    msg = "Uploaded %s to R2 (%s). Bucket now about %s of your %.1f GB limit." % (
        name, human(size), human(used + size), conf["cap_gb"])
    if removed:
        msg += " Removed %d old backup%s from R2." % (removed, "" if removed == 1 else "s")
    set_setting("r2_last", time.strftime("%m/%d/%Y %I:%M %p ") + msg)
    return msg


# ============================================================== R2 storage browser
R2_PREFIX_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._ -]{0,100}/){0,8}$")


def r2_clean_prefix(prefix):
    prefix = (prefix or "").strip().lstrip("/")
    if prefix and not prefix.endswith("/"):
        prefix += "/"
    if ".." in prefix or not R2_PREFIX_RE.match(prefix):
        return ""
    return prefix


def r2_upload_file(conf, key, stream, size, used):
    cap = conf["cap_gb"] * 1024 ** 3
    if used + size > cap:
        raise R2Error("Not uploaded: it would go over your %.1f GB safety limit (%s used now)." % (
            conf["cap_gb"], human(used)))
    r2_request(conf, "PUT", key, body=stream, length=size)
    return used + size


# ============================================================== backups
def list_backups():
    out = []
    try:
        for name in os.listdir(BACKUP_DIR):
            if name.endswith((".tar.gz", ".tgz")):
                p = os.path.join(BACKUP_DIR, name)
                out.append({"name": name, "size": os.path.getsize(p), "mtime": int(os.path.getmtime(p))})
    except OSError:
        pass
    return sorted(out, key=lambda b: b["mtime"], reverse=True)


def prune_local(keep):
    """Keep the newest `keep` backups of each app (safety copies from restores/updates count too)."""
    removed, seen = 0, {}
    for b in list_backups():
        owner = app_for_backup(b["name"])
        key = owner["id"] if owner else "?"
        seen[key] = seen.get(key, 0) + 1
        if seen[key] > keep:
            try:
                os.remove(os.path.join(BACKUP_DIR, b["name"]))
                removed += 1
            except OSError:
                pass
    return removed


def backup_name_ok(name):
    return bool(re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}\.(tar\.gz|tgz)$", name or "")) and ".." not in name


# ============================================================== file manager paths
def library():
    """The apps this panel offers (read from the root-owned library folder)."""
    if "library" in g:
        return g.library
    out = []
    try:
        names = sorted(os.listdir(APPS_LIBRARY))
    except OSError:
        names = []
    for d in names:
        try:
            with open(os.path.join(APPS_LIBRARY, d, "app.json")) as f:
                m = json.load(f)
        except (OSError, ValueError):
            continue
        if m.get("id") != d:
            continue
        out.append({k: str(m.get(k, "") or "") for k in ("id", "name", "version", "by", "description", "icon",
                                                         "entry", "requirements", "data", "first_run_note")})
    out.sort(key=lambda a: (a["id"] != "pythonforums", a["name"].lower()))
    g.library = out
    return out


def lib_app(app_id):
    return next((a for a in library() if a["id"] == app_id), None)


def apps_state():
    if "apps_state" not in g:
        g.apps_state = {a["id"]: a for a in helper("apps-status").get("apps", [])}
    return g.apps_state


def installed_apps():
    st = apps_state()
    return [dict(a, **st[a["id"]]) for a in library() if st.get(a["id"], {}).get("installed")]


def app_for_backup(name):
    """Which app a backup file belongs to, from its name (longest matching prefix wins)."""
    best = None
    for a in apps_state().values():
        if name.startswith(a["prefix"] + "-") and (not best or len(a["prefix"]) > len(best["prefix"])):
            best = a
    return best


def files_app():
    """Which app's folder the file manager is showing."""
    app_id = request.values.get("app", "pythonforums")
    st = apps_state().get(app_id)
    if not st or not st.get("installed"):
        st = apps_state().get("pythonforums")
        app_id = "pythonforums"
    return app_id, (st["dir"] if st else FORUMS_DIR)


def safe_path(rel, root=None):
    rel = (rel or "").strip().strip("/")
    root = os.path.realpath(root or FORUMS_DIR)
    full = os.path.realpath(os.path.join(root, rel))
    if full != root and not full.startswith(root + os.sep):
        abort(403)
    return full, os.path.relpath(full, root).replace(os.sep, "/") if full != root else ""


def is_protected(rel, app_id="pythonforums"):
    if app_id == "pythonforums" and (rel in PROTECTED or rel.startswith("data/forums.db")):
        return True
    a = lib_app(app_id) or {}
    data = a.get("data") or "data"
    keep = {a.get("entry"), a.get("requirements"), data, ".venv", ".tfapp-version"} - {None, ""}
    if rel in keep:
        return True
    top, _, name = rel.partition("/")
    return top == data and "/" not in name and name.endswith((".db", ".sqlite", ".sqlite3", "-wal", "-shm"))


# ============================================================== icons (simple line drawings)
ICONS = {
    "home": '<path d="M3 11l9-8 9 8"/><path d="M5 10v10h5v-6h4v6h5V10"/>',
    "forums": '<path d="M4 5h16v10H9l-5 4z"/><path d="M8 9h8M8 12h5"/>',
    "globe": '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.5 3 14.5 0 18M12 3c-3 3.5-3 14.5 0 18"/>',
    "shield": '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/>',
    "update": '<path d="M20 12a8 8 0 1 1-2.3-5.6"/><path d="M20 4v5h-5"/>',
    "files": '<path d="M3 6h7l2 2h9v11H3z"/>',
    "backup": '<path d="M7 18a5 5 0 0 1-.6-10A6 6 0 0 1 18 9a4.5 4.5 0 0 1-1 9"/><path d="M12 12v8M9 15l3-3 3 3"/>',
    "logs": '<path d="M6 3h9l4 4v14H6z"/><path d="M9 10h7M9 14h7M9 18h4"/>',
    "user": '<circle cx="12" cy="8" r="4"/><path d="M4 21c1.5-4 4.5-6 8-6s6.5 2 8 6"/>',
    "power": '<path d="M12 3v9"/><path d="M6.3 6.3a8 8 0 1 0 11.4 0"/>',
    "out": '<path d="M10 4H5v16h5"/><path d="M15 8l4 4-4 4M19 12H9"/>',
    "apps": '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/>'
            '<rect x="3" y="14" width="7" height="7" rx="1.5"/><path d="M17.5 14v7M14 17.5h7"/>',
    "undo": '<path d="M9 14L4 9l5-5"/><path d="M4 9h11a5 5 0 0 1 0 10h-3"/>',
    "photo": '<rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="9" cy="10" r="2"/><path d="M21 16l-5-5-8 8"/>',
}
NAV = [("dashboard", "Home", "home"), ("forums", "Forums", "forums"), ("apps", "Apps", "apps"), ("domains", "Domains & HTTPS", "globe"),
       ("security", "Security", "shield"), ("undo", "Undo changes", "undo"), ("updates", "Updates", "update"), ("files", "Files", "files"),
       ("backups", "Backups", "backup"), ("storage", "R2 Storage", "globe"), ("logs", "Logs", "logs"), ("account", "My Account", "user"), ("about", "About", "logs")]


def icon(name, cls="ico"):
    return Markup('<svg class="%s" viewBox="0 0 24 24" aria-hidden="true">%s</svg>' % (cls, ICONS.get(name, "")))


app.jinja_env.globals.update(icon=icon, NAV=NAV, VERSION=VERSION, DEMO=DEMO)


@app.context_processor
def ctx():
    size = request.cookies.get("tsize", "1")
    until = 0
    if g.get("user"):
        try:
            until = int(setting("safe_until", "0") or 0)
        except ValueError:
            until = 0
    return {"tsize": size if size in ("0", "1", "2", "3") else "1", "user": g.get("user"),
            "safe_until": until if until > time.time() else 0}


# ============================================================== routes: first-time setup + sign in
@app.route("/setup", methods=["GET", "POST"])
def setup():
    if db().execute("SELECT 1 FROM users").fetchone():
        return redirect(url_for("login"))
    error = None
    if request.method == "POST":
        token = request.form.get("token", "").strip()
        name = request.form.get("username", "").strip()
        pw, pw2 = request.form.get("password", ""), request.form.get("password2", "")
        if blocked(client_ip(), "setup"):
            error = "Too many wrong tries. Wait 15 minutes."
        elif not hmac.compare_digest(token, secret_file("setup-token.txt", 9)):
            record_attempt("setup", False)
            error = "That setup code isn't right. It was shown when the panel was installed."
        elif not NAME_RE.match(name):
            error = "Pick a username of 3 to 32 letters or numbers (no spaces)."
        elif len(pw) < 12:
            error = "The password needs at least 12 characters. A short sentence works great."
        elif pw != pw2:
            error = "The two passwords don't match."
        else:
            session.clear()
            session["setup"] = {"username": name, "pw_hash": generate_password_hash(pw),
                                "totp": totp_new_secret()}
            session["csrf"] = secrets.token_urlsafe(32)
            return redirect(url_for("setup_2fa"))
    return render_template("setup.html", error=error)


@app.route("/setup/2fa", methods=["GET", "POST"])
def setup_2fa():
    s = session.get("setup")
    if not s or db().execute("SELECT 1 FROM users").fetchone():
        return redirect(url_for("setup"))
    error = None
    if request.method == "POST":
        if totp_check(s["totp"], request.form.get("code")):
            codes, hashed = new_recovery_codes()
            cur = db().execute("INSERT INTO users(username, pw_hash, totp_secret, recovery, created_at) "
                               "VALUES (?,?,?,?,?)", (s["username"], s["pw_hash"], s["totp"], hashed,
                                                      int(time.time())))
            db().commit()
            try:
                os.remove(os.path.join(DATA_DIR, "setup-token.txt"))
            except OSError:
                pass
            session.clear()
            session.update(uid=cur.lastrowid, pwv=1, last=time.time(), csrf=secrets.token_urlsafe(32))
            g.user = db().execute("SELECT * FROM users WHERE id=?", (cur.lastrowid,)).fetchone()
            audit("Created the panel account")
            return render_template("recovery.html", codes=codes, first=True)
        error = "That code didn't match. Check the phone's clock is right and try the newest code."
    uri = "otpauth://totp/%s?secret=%s&issuer=%s" % (
        urllib.parse.quote("Tony Ford's Server Panel:" + s["username"]), s["totp"],
        urllib.parse.quote("Tony Ford's Server Panel"))
    return render_template("setup2fa.html", qr=qr_svg(uri), secret=s["totp"], error=error)


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("dashboard"))
    error = None
    if request.method == "POST":
        name = request.form.get("username", "").strip()
        pw = request.form.get("password", "")
        if blocked(client_ip(), name):
            error = "Too many wrong tries. Sign-in is paused for 15 minutes for safety."
        else:
            u = db().execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()
            if u and check_password_hash(u["pw_hash"], pw):
                csrf = secrets.token_urlsafe(32)
                session.clear()
                session.update(pre_uid=u["id"], pre_time=time.time(), csrf=csrf)
                return redirect(url_for("login_2fa"))
            check_password_hash(generate_password_hash("x"), pw) if not u else None
            record_attempt(name, False)
            error = "Wrong username or password."
    return render_template("login.html", error=error)


@app.route("/login/code", methods=["GET", "POST"])
def login_2fa():
    uid = session.get("pre_uid")
    if not uid or time.time() - session.get("pre_time", 0) > 300:
        session.clear()
        return redirect(url_for("login"))
    u = db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    error = None
    if request.method == "POST":
        code = request.form.get("code", "").strip()
        ok = False
        if blocked(client_ip(), u["username"]):
            error = "Too many wrong tries. Sign-in is paused for 15 minutes for safety."
        elif "-" in code or len(code) > 8:      # a recovery code
            hashes = json.loads(u["recovery"] or "[]")
            for i, h in enumerate(hashes):
                if check_password_hash(h, code.lower()):
                    hashes.pop(i)
                    db().execute("UPDATE users SET recovery=? WHERE id=?", (json.dumps(hashes), u["id"]))
                    db().commit()
                    ok = "You used a recovery code. %d left. Make new ones in My Account." % len(hashes)
                    break
        else:
            ok = totp_check(u["totp_secret"], code, u["id"])
        if ok:
            record_attempt(u["username"], True)
            ensure_secure_cookie()
            csrf = secrets.token_urlsafe(32)
            session.clear()
            session.update(uid=u["id"], pwv=u["pw_version"], last=time.time(), csrf=csrf)
            g.user = u
            if isinstance(ok, str):
                flash(ok, "info")
            audit("Signed in")
            return redirect(url_for("dashboard"))
        if not error:
            record_attempt(u["username"], False)
            error = "That code didn't work. Use the newest 6-digit code from your phone app."
    return render_template("login2fa.html", error=error)


@app.route("/logout", methods=["POST"])
def logout():
    if g.user:
        audit("Signed out")
    session.clear()
    flash("You are signed out.", "info")
    return redirect(url_for("login"))


@app.route("/textsize/<n>")
def textsize(n):
    nxt = request.args.get("next", "/")
    if not nxt.startswith("/") or nxt.startswith("//"):
        nxt = "/"
    resp = redirect(nxt)
    if n in ("0", "1", "2", "3"):
        resp.set_cookie("tsize", n, max_age=10 * 365 * 86400, samesite="Strict", httponly=True)
    return resp


# ============================================================== routes: dashboard
@app.route("/")
@login_required
def dashboard():
    st = helper("status-all").get("services", {})
    backups = list_backups()
    return render_template("dashboard.html", s=stats(), services=st, last_backup=backups[0] if backups else None,
                           pending=setting("updates_count", "?"), ips=server_ips(), fv=forums_version(),
                           r2=r2_conf(), r2_used=int(setting("r2_used", "0") or 0),
                           apps=[a for a in installed_apps() if a["id"] != "pythonforums"])


@app.route("/api/stats")
@login_required
def api_stats():
    s = stats()
    s["h"] = {"mem": "%s of %s" % (human(s["mem"]["used"]), human(s["mem"]["total"])),
              "disk": "%s of %s" % (human(s["disk"]["used"]), human(s["disk"]["total"])),
              "net_in": human(s["net"]["rate_rx"]) + "/s", "net_out": human(s["net"]["rate_tx"]) + "/s",
              "month": ("%s in, %s out" % (human(s["month"]["rx"]), human(s["month"]["tx"]))) if s["month"]
              else "%s in, %s out (since restart)" % (human(s["net"]["rx"]), human(s["net"]["tx"]))}
    return jsonify(s)


@app.route("/about")
@login_required
def about():
    return render_template("about.html")


@app.route("/about.png")
@login_required
def about_photo():
    return send_file(os.path.join(os.path.dirname(os.path.abspath(__file__)), "about.png"), mimetype="image/png",
                     max_age=86400)


@app.route("/quick", methods=["POST"])
@login_required
def quick():
    do = request.form.get("do", "")
    if do == "web-restart":
        res = helper("service", "restart", "caddy")
        audit("Quick: restarted the web server")
        flash("Web server restarted." if res.get("ok") else res.get("out"), "ok" if res.get("ok") else "error")
    elif do == "reboot":
        audit("Quick: restarted the server")
        res = helper("reboot")
        flash(res.get("out"), "ok" if res.get("ok") else "error")
    return redirect(url_for("dashboard"))


@app.route("/storage", methods=["GET", "POST"])
@login_required
def storage():
    conf = r2_conf()
    prefix = r2_clean_prefix(request.values.get("prefix", ""))
    ready = bool(conf["account"] and conf["bucket"] and conf["key"] and conf["secret"])
    if request.method == "POST" and ready:
        do = request.form.get("do", "")
        try:
            items = r2_list(conf)
            used = sum(i["size"] for i in items)
            if do == "upload":
                n = 0
                for f in request.files.getlist("files"):
                    name = secure_filename(f.filename or "")
                    if not name:
                        continue
                    f.stream.seek(0, 2)
                    size = f.stream.tell()
                    f.stream.seek(0)
                    used = r2_upload_file(conf, prefix + name, f.stream, size, used)
                    n += 1
                set_setting("r2_used", used)
                audit("Storage: uploaded %d file(s) to R2 /%s" % (n, prefix))
                flash("Uploaded %d file%s. Bucket now about %s of your %.1f GB limit." % (
                    n, "" if n == 1 else "s", human(used), conf["cap_gb"]), "ok")
            elif do == "mkdir":
                name = secure_filename(request.form.get("name", ""))
                if not name:
                    raise R2Error("Type a folder name.")
                r2_request(conf, "PUT", prefix + name + "/", body=b"", length=0)
                audit("Storage: new R2 folder /%s%s" % (prefix, name))
                flash("Folder made.", "ok")
            elif do == "delete":
                key = request.form.get("key", "")
                if ".." in key or not key.startswith(prefix) or key == prefix:
                    raise R2Error("Can't delete that.")
                gone = [i for i in items if i["key"] == key or (key.endswith("/") and i["key"].startswith(key))]
                for i in gone:
                    r2_request(conf, "DELETE", i["key"], count=False)
                used -= sum(i["size"] for i in gone)
                set_setting("r2_used", max(0, used))
                audit("Storage: deleted R2 /%s (%d object(s))" % (key, len(gone)))
                flash("Deleted.", "ok")
        except R2Error as e:
            flash(str(e), "error")
        return redirect(url_for("storage", prefix=prefix))
    folders, files_, used, error = [], [], 0, ""
    if ready:
        try:
            items = r2_list(conf)
            used = sum(i["size"] for i in items)
            set_setting("r2_used", used)
            seen = {}
            for i in items:
                if not i["key"].startswith(prefix) or i["key"] == prefix:
                    continue
                rest = i["key"][len(prefix):]
                if "/" in rest:
                    top = rest.split("/", 1)[0]
                    d = seen.setdefault(top, {"name": top, "key": prefix + top + "/", "size": 0, "count": 0})
                    d["size"] += i["size"]
                    d["count"] += 0 if rest.endswith("/") and rest.count("/") == 1 else 1
                else:
                    files_.append(dict(i, name=rest))
            folders = sorted(seen.values(), key=lambda d: d["name"].lower())
            files_.sort(key=lambda i: i["name"].lower())
        except R2Error as e:
            error = str(e)
    crumbs, acc = [], ""
    for part in prefix.strip("/").split("/") if prefix else []:
        acc += part + "/"
        crumbs.append((part, acc))
    parent = "/".join(prefix.strip("/").split("/")[:-1]) if prefix else None
    return render_template("storage.html", ready=ready, conf=conf, prefix=prefix, folders=folders, files=files_,
                           used=used, cap=conf["cap_gb"] * 1024 ** 3, error=error, crumbs=crumbs, parent=parent)


# ============================================================== routes: forums service
@app.route("/forums", methods=["GET", "POST"])
@login_required
def forums():
    if request.method == "POST":
        verb = request.form.get("do")
        if verb in ("start", "stop", "restart"):
            res = helper("service", verb, "forums")
            audit("Forums: %s" % verb)
            flash(res.get("out") or "Done.", "ok" if res.get("ok") else "error")
        elif verb == "upload":
            f = request.files.get("zip")
            if not f or not f.filename.lower().endswith(".zip"):
                flash("Pick the Python Forums ZIP file first.", "error")
            else:
                name = "forums-%d.zip" % int(time.time())
                f.save(os.path.join(INCOMING, name))
                audit("Forums: uploaded %s for install/update" % secure_filename(f.filename))
                job = start_job("Installing the forums", "forums-update", name)
                return redirect(url_for("job_page", jid=job.id))
        return redirect(url_for("forums"))
    st = helper("service", "status", "forums")
    logs = helper("logs", "forums", 40)
    if isinstance(logs, dict) and logs.get("out"):
        logs["out"] = hide_secrets(logs["out"])
    doms = load_domains().get("forums", {}).get("domains", [])
    return render_template("forums.html", st=st, fv=forums_version(), logs=logs.get("out", ""), doms=doms)


# ============================================================== routes: domains
def load_domains():
    try:
        with open(DOMAINS_JSON) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def dns_check(domain, ips):
    try:
        found = sorted({ai[4][0] for ai in socket.getaddrinfo(domain, 443, proto=socket.IPPROTO_TCP)})
    except OSError:
        return {"domain": domain, "found": [], "state": "missing"}
    if any(ip in ips for ip in found):
        state = "good"
    elif any(ip.startswith(("104.", "172.6", "188.114.", "2606:4700")) for ip in found):
        state = "cloudflare"
    else:
        state = "other"
    return {"domain": domain, "found": found, "state": state}


@app.route("/domains", methods=["GET", "POST"])
@login_required
def domains():
    cfg = load_domains()
    if request.method == "POST":
        def clean(text):
            out = []
            for d in re.split(r"[\s,]+", text.lower()):
                d = re.sub(r"^https?://", "", d).strip("/").strip(".")
                if d and d not in out:
                    out.append(d)
            return out[:10]
        if request.form.get("do") == "custom":
            dom = request.form.get("domain", "").strip().lower()
            text = request.form.get("rules", "")
            if not DOMAIN_RE.match(dom) or len(text) > 20000:
                flash("Those rules are too long (20,000 letters is the most).", "error")
                return redirect(url_for("domains"))
            src = "-"
            if text.strip():
                os.makedirs(INCOMING, exist_ok=True)
                src = "rules-%s.txt" % secrets.token_hex(6)
                with open(os.path.join(INCOMING, src), "w") as f:
                    f.write(text)
            res = helper("custom-rules", dom, src)
            audit("Custom rules %s for %s" % ("saved" if text.strip() else "removed", dom))
            flash(res.get("out") or "Done.", "ok" if res.get("ok") else "error")
            return redirect(url_for("domains") + "#rules")
        port_text = request.form.get("forums_port", "").strip()
        port = int(port_text) if port_text.isdigit() else 0
        if port_text and not (1024 <= port <= 65535 and port not in (8090, 2019)):
            flash("The main site port must be a number from 1024 to 65535 (not 8090 or 2019).", "error")
            return redirect(url_for("domains"))
        cfg = {"email": request.form.get("email", "").strip(),
               "forums": {"domains": clean(request.form.get("forums_domains", "")),
                          "redirect_www": request.form.get("redirect_www") == "1",
                          "cloudflare": request.form.get("forums_cf") == "1", "port": port or None},
               "panel": {"domains": clean(request.form.get("panel_domain", ""))[:1] if
                         request.form.get("panel_on") == "1" else [],
                         "cloudflare": request.form.get("panel_cf") == "1"},
               "apps": {}}
        for a in installed_apps():
            if a["id"] != "pythonforums":
                cfg["apps"][a["id"]] = {"domains": clean(request.form.get("app_" + a["id"], "")),
                                        "cloudflare": request.form.get("appcf_" + a["id"]) == "1"}
        every = cfg["forums"]["domains"] + cfg["panel"]["domains"] + \
            [d for v in cfg["apps"].values() for d in v["domains"]]
        bad = [d for d in every if not DOMAIN_RE.match(d)]
        dupes = sorted({d for d in every if every.count(d) > 1})
        if dupes and not bad:
            flash("Each address can only be used once: %s" % dupes[0], "error")
            return render_template("domains.html", cfg=cfg, ips=server_ips(), checks=None,
                                   apps=[a for a in installed_apps() if a["id"] != "pythonforums"])
        if bad:
            flash("That doesn't look like a domain: %s (example: tonyford.us)" % bad[0][:80], "error")
            return render_template("domains.html", cfg=cfg, ips=server_ips(), checks=None,
                                   apps=[a for a in installed_apps() if a["id"] != "pythonforums"])
        with open(DOMAINS_JSON + ".tmp", "w") as f:
            json.dump(cfg, f, indent=1)
        os.replace(DOMAINS_JSON + ".tmp", DOMAINS_JSON)
        res = helper("domains-apply")
        audit("Domains saved: forums=%s panel=%s" % (",".join(cfg["forums"]["domains"]) or "-",
                                                     ",".join(cfg["panel"]["domains"]) or "off"))
        flash(res.get("out") or "Saved.", "ok" if res.get("ok") else "error")
        return redirect(url_for("domains"))
    ips = server_ips()
    every = cfg.get("forums", {}).get("domains", []) + cfg.get("panel", {}).get("domains", []) + \
        [d for v in (cfg.get("apps") or {}).values() for d in v.get("domains", [])]
    checks = None
    if request.args.get("check"):
        https = {x["domain"]: x for x in helper("https-status", timeout=90).get("sites", [])}
        checks = []
        for d in every:
            c = dns_check(d, ips)
            h = https.get(d, {})
            c.update(has=h.get("has"), days=h.get("days"), tip=h.get("tip", ""))
            if not c.get("has") and c["state"] in ("other", "missing"):
                c["tip"] = ("This domain points to %s, but this server is %s. Change the A record at your DNS "
                            "company to %s, wait a few minutes, then press Check again."
                            % (", ".join(c["found"]) or "nothing yet", ", ".join(ips) or "unknown",
                               (ips or ["this server"])[0]))
            checks.append(c)
    info = helper("domains-info")
    rules = {}
    for d in site_names(cfg):
        try:
            with open(os.path.join("/etc/caddy/extra", d, "custom.caddy")) as f:
                rules[d] = "\n".join(l for l in f.read().splitlines() if not l.startswith("# Custom rules for "))
        except OSError:
            rules[d] = ""
    return render_template("domains.html", cfg=cfg, ips=ips, checks=checks, rules=rules,
                           main_port=info.get("forums_port", 8080),
                           apps=[a for a in installed_apps() if a["id"] != "pythonforums"])


def site_names(cfg):
    """The main address of each site (same rule as the helper), for the Custom rules boxes."""
    out = []
    f = cfg.get("forums") or {}
    doms = [str(d).lower() for d in f.get("domains", [])][:10]
    if doms:
        main = [d for d in doms if not (f.get("redirect_www") and d.startswith("www.") and d[4:] in doms)]
        out.append(main[0])
    for site in (cfg.get("apps") or {}).values():
        doms = [str(d).lower() for d in (site or {}).get("domains", [])][:10]
        if doms:
            out.append([d for d in doms if not (d.startswith("www.") and d[4:] in doms)][0])
    return [d for d in out if DOMAIN_RE.match(d)]


# ============================================================== routes: security
@app.route("/security", methods=["GET", "POST"])
@login_required
def security():
    if request.method == "POST":
        do = request.form.get("do", "")
        arg = request.form.get("arg", "").strip()
        table = {"fw-on": ("ufw", "enable"), "fw-off": ("ufw", "disable"), "port-open": ("ufw", "allow", arg),
                 "port-close": ("ufw", "close", arg), "ip-block": ("ufw", "block-ip", arg),
                 "ip-unblock": ("ufw", "unblock-ip", arg), "f2b-on": ("f2b", "enable"),
                 "f2b-off": ("f2b", "disable"), "unban": ("f2b", "unban", arg)}
        if do in table:
            if do in ("port-open", "port-close") and re.fullmatch(r"\d{1,5}", arg):
                arg = arg + "/tcp"
                table[do] = table[do][:2] + (arg,)
            res = helper(*table[do])
            audit("Security: %s %s" % (do, arg))
            if res.get("safe_until"):
                set_setting("safe_until", int(res["safe_until"]))
            flash(res.get("out") or "Done.", "ok" if res.get("ok") else "error")
        return redirect(url_for("security"))
    fw = helper("ufw", "status")
    f2b = helper("f2b", "status")
    attempts = db().execute("SELECT * FROM attempts ORDER BY id DESC LIMIT 15").fetchall()
    return render_template("security.html", fw=fw, f2b=f2b, attempts=attempts,
                           fw_on="Status: active" in fw.get("out", ""))


@app.route("/safemode", methods=["POST"])
@login_required
def safemode():
    do = request.form.get("do")
    if do == "keep":
        res = helper("safemode", "confirm")
        audit("Firewall change kept (safe mode confirmed)")
    else:
        res = helper("safemode", "revert-now")
        audit("Firewall change undone (safe mode)")
    set_setting("safe_until", 0)
    flash(res.get("out") or "Done.", "ok" if res.get("ok") else "error")
    back = request.form.get("next", "/security")
    return redirect(back if back.startswith("/") and not back.startswith("//") else "/security")


PART_WORDS = {"web": "Web server + domains", "firewall": "Firewall", "blocker": "Brute-force blocker"}


@app.route("/undo", methods=["GET", "POST"])
@login_required
def undo():
    if request.method == "POST":
        name = request.form.get("name", "")
        if not re.fullmatch(r"\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d-[0-9a-f]{6}\.tar\.gz", name):
            abort(400)
        res = helper("undo", name, timeout=180)
        audit("Undo: put back settings from %s" % name)
        flash(res.get("out") or "Done.", "ok" if res.get("ok") else "error")
        return redirect(url_for("undo"))
    res = helper("undo-list")
    snaps = res.get("snapshots", [])
    for sn in snaps:
        sn["what"] = ", ".join(PART_WORDS.get(p, p) for p in sn.get("parts", []))
    return render_template("undo.html", snaps=snaps)


# ============================================================== routes: updates
@app.route("/updates", methods=["GET", "POST"])
@login_required
def updates():
    if request.method == "POST":
        do = request.form.get("do")
        if do == "check":
            res = helper("updates", "check", timeout=900)
            set_setting("updates_count", res.get("count", 0))
            set_setting("updates_security", res.get("security", 0))
            set_setting("updates_list", res.get("out", "")[:20000])
            set_setting("updates_checked", int(time.time()))
            flash("Checked. %s update%s waiting." % (res.get("count", 0), "" if res.get("count") == 1 else "s"),
                  "ok" if res.get("ok") else "error")
        elif do in ("security", "all"):
            audit("Updates: installing %s" % do)
            set_setting("updates_count", "?")
            job = start_job("Installing %s updates" % ("security" if do == "security" else "all"), "updates", do)
            return redirect(url_for("job_page", jid=job.id))
        elif do in ("auto-on", "auto-off"):
            res = helper("updates", do)
            audit("Updates: %s" % do)
            flash(res.get("out"), "ok" if res.get("ok") else "error")
        elif do == "reboot":
            if request.form.get("confirm", "").strip().upper() != "RESTART":
                flash("Type RESTART in the box to restart the server.", "error")
            else:
                audit("Restarted the server")
                res = helper("reboot")
                flash(res.get("out"), "ok" if res.get("ok") else "error")
        return redirect(url_for("updates"))
    st = helper("status-all").get("services", {})
    auto = helper("updates", "auto-status").get("auto", False)
    return render_template("updates.html", count=setting("updates_count", "?"),
                           security=setting("updates_security", "?"), listing=setting("updates_list", ""),
                           checked=setting("updates_checked", ""), auto=auto,
                           reboot=st.get("reboot_required"))


# ============================================================== routes: background job page
@app.route("/job/<jid>")
@login_required
def job_page(jid):
    job = JOBS.get(jid) or abort(404)
    return render_template("job.html", job=job)


@app.route("/api/job/<jid>")
@login_required
def api_job(jid):
    job = JOBS.get(jid) or abort(404)
    since = request.args.get("since", 0, type=int)
    return jsonify(lines=job.lines[since:], next=len(job.lines), done=job.done, ok=job.ok)


# ============================================================== routes: apps
@app.route("/apps", methods=["GET", "POST"])
@login_required
def apps():
    if request.method == "POST":
        app_id = request.form.get("app", "")
        a = lib_app(app_id)
        do = request.form.get("do")
        if not a:
            abort(404)
        if do in ("install", "reinstall"):
            audit("Apps: %s %s" % (do, a["name"]))
            job = start_job("%s %s" % ("Installing" if do == "install" else "Updating", a["name"]),
                            "app-install", app_id)
            return redirect(url_for("job_page", jid=job.id))
        if do == "upload":
            f = request.files.get("zip")
            if not f or not f.filename.lower().endswith(".zip"):
                flash("Pick the app's ZIP file first.", "error")
                return redirect(url_for("apps"))
            name = "%s-%d.zip" % (app_id, int(time.time()))
            f.save(os.path.join(INCOMING, name))
            audit("Apps: uploaded %s for %s" % (secure_filename(f.filename), a["name"]))
            job = start_job("Updating %s from your ZIP" % a["name"], "app-install", app_id, name)
            return redirect(url_for("job_page", jid=job.id))
        if do in ("start", "stop", "restart"):
            res = helper("service", do, "app:" + app_id)
            audit("Apps: %s %s" % (do, a["name"]))
            flash(res.get("out") or "Done.", "ok" if res.get("ok") else "error")
        elif do == "uninstall":
            if request.form.get("confirm", "").strip().lower() != a["name"].lower():
                flash("Type the app's name (%s) to remove it." % a["name"], "error")
            else:
                res = helper("app-uninstall", app_id, timeout=1800)
                audit("Apps: removed %s" % a["name"])
                if res.get("ok") and os.path.exists(DOMAINS_JSON):
                    helper("domains-apply")      # take its web address out of the web server
                flash(res.get("out"), "ok" if res.get("ok") else "error")
        return redirect(url_for("apps"))
    st = apps_state()
    cfg = load_domains()
    cards = []
    for a in library():
        s_ = st.get(a["id"], {})
        doms = cfg.get("forums", {}).get("domains", []) if a["id"] == "pythonforums" else \
            (cfg.get("apps") or {}).get(a["id"], {}).get("domains", [])
        cards.append(dict(a, installed=s_.get("installed", False), state=s_.get("state", "unknown"),
                          iversion=(forums_version() or s_.get("version", "")) if a["id"] == "pythonforums" and
                          s_.get("installed") else s_.get("version", ""), domains=doms))
    return render_template("apps.html", cards=cards)


# ============================================================== routes: file manager
@app.route("/files", methods=["GET", "POST"])
@login_required
def files():
    app_id, root = files_app()
    full, rel = safe_path(request.values.get("path", ""), root)
    if request.method == "POST":
        do = request.form.get("do")
        try:
            if do == "upload":
                n = 0
                for f in request.files.getlist("files"):
                    name = secure_filename(f.filename or "")
                    if name:
                        f.save(os.path.join(full, name))
                        n += 1
                audit("Files: uploaded %d file(s) to /%s" % (n, rel))
                flash("Uploaded %d file%s." % (n, "" if n == 1 else "s"), "ok")
            elif do == "mkdir":
                name = secure_filename(request.form.get("name", ""))
                if not name:
                    raise ValueError("Type a folder name.")
                os.makedirs(os.path.join(full, name))
                audit("Files: new folder /%s" % (rel + "/" + name).strip("/"))
                flash("Folder made.", "ok")
            elif do in ("rename", "delete"):
                tfull, trel = safe_path(request.form.get("target", ""), root)
                if is_protected(trel, app_id) or not trel:
                    raise ValueError("That one is needed by the app, so it can't be moved or deleted here.")
                if do == "rename":
                    new = secure_filename(request.form.get("name", ""))
                    if not new:
                        raise ValueError("Type a new name.")
                    os.rename(tfull, os.path.join(os.path.dirname(tfull), new))
                    audit("Files: renamed /%s to %s" % (trel, new))
                    flash("Renamed.", "ok")
                else:
                    stamp = time.strftime("%Y%m%d-%H%M%S")
                    dest = os.path.join(TRASH, stamp + "__" + app_id + "__" + trel.replace("/", "%2F"))
                    shutil.move(tfull, dest)
                    audit("Files: moved /%s to the trash" % trel)
                    flash("Moved to the trash. You can put it back from the Trash page.", "ok")
        except (OSError, ValueError) as e:
            flash(str(e) if isinstance(e, ValueError) else "That didn't work: %s" % e.strerror, "error")
        return redirect(url_for("files", path=rel, app=app_id))
    if os.path.isfile(full):
        return redirect(url_for("file_edit", path=rel, app=app_id))
    entries = []
    try:
        for name in os.listdir(full):
            p = os.path.join(full, name)
            st = os.lstat(p)
            entries.append({"name": name, "dir": os.path.isdir(p), "size": st.st_size, "mtime": st.st_mtime,
                            "rel": (rel + "/" + name).strip("/"),
                            "protected": is_protected((rel + "/" + name).strip("/"), app_id)})
    except OSError as e:
        flash("Can't open this folder: %s" % e.strerror, "error")
    entries.sort(key=lambda e: (not e["dir"], e["name"].lower()))
    crumbs, acc = [], ""
    for part in rel.split("/") if rel else []:
        acc = (acc + "/" + part).strip("/")
        crumbs.append((part, acc))
    return render_template("files.html", entries=entries, rel=rel, crumbs=crumbs, root=root, app=app_id,
                           apps=installed_apps(), parent=os.path.dirname(rel) if rel else None,
                           data_dir=(lib_app(app_id) or {}).get("data") or "data")


TEXT_EXT = (".py", ".txt", ".md", ".html", ".css", ".js", ".json", ".cfg", ".ini", ".toml", ".yml", ".yaml",
            ".sh", ".bat", ".svg", ".xml", ".csv", ".m3u", ".m3u8", ".log", ".conf")


@app.route("/files/edit", methods=["GET", "POST"])
@login_required
def file_edit():
    app_id, root = files_app()
    full, rel = safe_path(request.values.get("path", ""), root)
    if not os.path.isfile(full):
        abort(404)
    is_text = rel.lower().endswith(TEXT_EXT) and os.path.getsize(full) < 1024 * 1024
    if request.method == "POST" and is_text:
        text = request.form.get("content", "").replace("\r\n", "\n")
        tmp = full + ".tfpanel-tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        shutil.copymode(full, tmp)
        os.replace(tmp, full)
        audit("Files: edited /%s" % rel)
        flash("Saved. If you changed code, restart the app (Apps page) so it uses the change.", "ok")
        return redirect(url_for("file_edit", path=rel, app=app_id))
    content = None
    if is_text:
        with open(full, encoding="utf-8", errors="replace") as f:
            content = f.read()
    return render_template("edit.html", rel=rel, content=content, size=os.path.getsize(full),
                           parent=os.path.dirname(rel), app=app_id)


@app.route("/files/download")
@login_required
def file_download():
    app_id, root = files_app()
    full, rel = safe_path(request.args.get("path", ""), root)
    if not os.path.isfile(full):
        abort(404)
    return send_file(full, as_attachment=True, download_name=os.path.basename(full))


@app.route("/files/trash", methods=["GET", "POST"])
@login_required
def trash():
    if request.method == "POST":
        do = request.form.get("do")
        if do == "restore":
            name = os.path.basename(request.form.get("name", ""))
            src = os.path.join(TRASH, name)
            if "__" in name and os.path.exists(src):
                parts = name.split("__")
                app_id, rel = (parts[1], parts[2]) if len(parts) == 3 else ("pythonforums", parts[1])
                st = apps_state().get(app_id)
                if not st or not st.get("installed"):
                    flash("Install that app again first, then put the file back.", "error")
                    return redirect(url_for("trash"))
                dest, rel = safe_path(rel.replace("%2F", "/"), st["dir"])
                if os.path.exists(dest):
                    dest += ".restored-" + time.strftime("%H%M%S")
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                shutil.move(src, dest)
                audit("Files: put back /%s" % rel)
                flash("Put back where it was.", "ok")
        elif do == "empty":
            if request.form.get("confirm", "").strip().upper() != "EMPTY":
                flash("Type EMPTY in the box to delete the trash forever.", "error")
            else:
                for name in os.listdir(TRASH):
                    p = os.path.join(TRASH, name)
                    shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.remove(p)
                audit("Files: emptied the trash")
                flash("Trash emptied.", "ok")
        return redirect(url_for("trash"))
    items = []
    for name in sorted(os.listdir(TRASH), reverse=True):
        if "__" in name:
            p = os.path.join(TRASH, name)
            parts = name.split("__")
            stamp, app_id, rel = parts if len(parts) == 3 else (parts[0], "pythonforums", parts[1])
            a = lib_app(app_id)
            items.append({"name": name, "rel": rel.replace("%2F", "/"), "when": stamp,
                          "app": a["name"] if a else app_id,
                          "size": os.path.getsize(p) if os.path.isfile(p) else 0, "dir": os.path.isdir(p)})
    return render_template("trash.html", items=items)


# ============================================================== routes: backups
@app.route("/backups", methods=["GET", "POST"])
@login_required
def backups():
    if request.method == "POST":
        do = request.form.get("do")
        if do == "now":
            app_id = request.form.get("app", "pythonforums")
            res = helper("backup", app_id, "manual", timeout=1800)
            audit("Backups: made a backup of %s" % app_id)
            msg = res.get("out", "")
            if res.get("ok") and r2_conf()["auto"]:
                try:
                    msg += " " + r2_upload_backup(r2_conf(), res["name"])
                except R2Error as e:
                    msg += " " + str(e)
            flash(msg, "ok" if res.get("ok") else "error")
        elif do == "r2":
            name = request.form.get("name", "")
            if backup_name_ok(name) and os.path.exists(os.path.join(BACKUP_DIR, name)):
                try:
                    flash(r2_upload_backup(r2_conf(), name), "ok")
                    audit("Backups: uploaded %s to R2" % name)
                except R2Error as e:
                    flash(str(e), "error")
        elif do == "delete":
            name = request.form.get("name", "")
            if backup_name_ok(name):
                try:
                    os.remove(os.path.join(BACKUP_DIR, name))
                    audit("Backups: deleted %s" % name)
                    flash("Backup deleted.", "ok")
                except OSError:
                    flash("Couldn't delete that backup.", "error")
        elif do == "restore":
            name = request.form.get("name", "")
            if request.form.get("confirm", "").strip().upper() != "RESTORE":
                flash("Type RESTORE in the box to put that backup back.", "error")
            elif backup_name_ok(name):
                owner = app_for_backup(name)
                if not owner:
                    flash("I can't tell which app that backup belongs to from its name.", "error")
                    return redirect(url_for("backups"))
                res = helper("restore", owner["id"], name, timeout=1800)
                audit("Backups: restored %s" % name)
                flash(res.get("out"), "ok" if res.get("ok") else "error")
        elif do == "upload":
            f = request.files.get("file")
            name = secure_filename(f.filename) if f else ""
            if not backup_name_ok(name):
                flash("Pick a backup file that ends in .tar.gz.", "error")
            else:
                f.save(os.path.join(BACKUP_DIR, name))
                audit("Backups: uploaded %s" % name)
                flash("Backup file added. You can restore it from the list.", "ok")
        elif do == "settings":
            keep = max(1, min(request.form.get("keep", 14, type=int), 90))
            set_setting("keep_local", keep)
            set_setting("r2_auto", "1" if request.form.get("r2_auto") == "1" else "0")
            set_setting("r2_keep", max(1, min(request.form.get("r2_keep", 7, type=int), 60)))
            cap = request.form.get("r2_cap_gb", 9, type=float)
            set_setting("r2_cap_gb", max(0.5, min(cap, R2_CAP_MAX_GB)))
            for k in ("r2_account", "r2_bucket", "r2_key"):
                v = request.form.get(k, "").strip()
                if re.fullmatch(r"[A-Za-z0-9._-]{0,100}", v):
                    set_setting(k, v)
            if request.form.get("r2_secret", "").strip():
                set_setting("r2_secret", request.form.get("r2_secret").strip())
            audit("Backups: settings saved")
            flash("Settings saved.", "ok")
        elif do == "r2-test":
            try:
                items = r2_list(r2_conf())
                used = sum(i["size"] for i in items)
                set_setting("r2_used", used)
                flash("R2 works. The bucket has %d file%s using %s of your %.1f GB limit." % (
                    len(items), "" if len(items) == 1 else "s", human(used), r2_conf()["cap_gb"]), "ok")
            except R2Error as e:
                flash(str(e), "error")
        return redirect(url_for("backups"))
    conf = r2_conf()
    items = list_backups()
    names = {a["id"]: a["name"] for a in library()}
    for b in items:
        owner = app_for_backup(b["name"])
        b["app"] = names.get(owner["id"], owner["id"]) if owner else "?"
    return render_template("backups.html", items=items, keep=setting("keep_local", "14"), r2=conf,
                           apps=installed_apps(),
                           r2_used=int(setting("r2_used", "0") or 0), r2_last=setting("r2_last", ""),
                           r2_ops=setting("r2_class_a", "0"), has_secret=bool(conf["secret"]))


@app.route("/backups/download/<name>")
@login_required
def backup_download(name):
    if not backup_name_ok(name):
        abort(404)
    p = os.path.join(BACKUP_DIR, name)
    if not os.path.isfile(p):
        abort(404)
    audit("Backups: downloaded %s" % name)
    return send_file(p, as_attachment=True, download_name=name)


# ============================================================== routes: logs
LOGS = [("forums", "Forums"), ("panel", "Panel"), ("caddy", "Web server"), ("ssh", "SSH sign-ins"),
        ("fail2ban", "Blocker"), ("apt", "Updates"), ("system", "System warnings"), ("activity", "Panel activity")]


@app.route("/logs")
@login_required
def logs():
    src = request.args.get("src", "forums")
    lines = request.args.get("n", 200, type=int)
    if src == "activity":
        rows = db().execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (max(10, min(lines, 2000)),)).fetchall()
        text = "\n".join("%s  %-12s %-15s %s" % (datetime.datetime.fromtimestamp(r["ts"]).strftime(
            "%m/%d/%Y %I:%M:%S %p"), r["username"], r["ip"], r["action"]) for r in rows) or "(nothing yet)"
    elif src in dict(LOGS) or (src.startswith("app:") and src[4:] in apps_state()):
        text = hide_secrets(helper("logs", src, lines).get("out", ""))
    else:
        abort(404)
    sources = LOGS[:1] + [("app:" + a["id"], a["name"]) for a in installed_apps() if a["id"] != "pythonforums"] \
        + LOGS[1:]
    return render_template("logs.html", text=text, src=src, n=lines, sources=sources)


# ============================================================== routes: account
@app.route("/account", methods=["GET", "POST"])
@login_required
def account():
    u = g.user
    if request.method == "POST":
        do = request.form.get("do")
        if do == "password":
            cur, new, new2 = (request.form.get(k, "") for k in ("current", "new", "new2"))
            if not check_password_hash(u["pw_hash"], cur):
                flash("Your current password isn't right.", "error")
            elif not totp_check(u["totp_secret"], request.form.get("code"), u["id"]):
                flash("The 6-digit code didn't work.", "error")
            elif len(new) < 12 or new != new2:
                flash("The new password needs 12+ characters, typed the same twice.", "error")
            else:
                db().execute("UPDATE users SET pw_hash=?, pw_version=pw_version+1 WHERE id=?",
                             (generate_password_hash(new), u["id"]))
                db().commit()
                session["pwv"] = u["pw_version"] + 1
                audit("Changed the password")
                flash("Password changed. Other signed-in devices were signed out.", "ok")
        elif do == "recovery":
            if not totp_check(u["totp_secret"], request.form.get("code"), u["id"]):
                flash("The 6-digit code didn't work.", "error")
            else:
                codes, hashed = new_recovery_codes()
                db().execute("UPDATE users SET recovery=? WHERE id=?", (hashed, u["id"]))
                db().commit()
                audit("Made new recovery codes")
                return render_template("recovery.html", codes=codes, first=False)
        elif do == "timeout":
            mins = request.form.get("minutes", 30, type=int)
            set_setting("session_minutes", max(5, min(mins, 240)))
            audit("Sign-out time set to %s min" % mins)
            flash("Saved.", "ok")
        return redirect(url_for("account"))
    left = len(json.loads(u["recovery"] or "[]"))
    return render_template("account.html", left=left, minutes=setting("session_minutes", "30"))


# ============================================================== static (kept inside this file)
@app.route("/static/panel.css")
def static_css():
    return Response(CSS, mimetype="text/css", headers={"Cache-Control": "max-age=3600"})


@app.route("/static/panel.js")
def static_js():
    return Response(JS, mimetype="application/javascript", headers={"Cache-Control": "max-age=3600"})


@app.route("/favicon.ico")
def favicon():
    svg = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="12" '
           'fill="#2a2724"/><path d="M14 22h30l6 6H38v8l-6 8h-8l4-8v-8H14z" fill="#f0a640"/></svg>')
    return Response(svg, mimetype="image/svg+xml", headers={"Cache-Control": "max-age=86400"})


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
def err(e):
    msgs = {400: e.description if isinstance(e.description, str) else "Something was off with that request.",
            403: "That place is off limits.", 404: "Nothing here.",
            413: "That file is too big (1 GB is the most)."}
    return render_template("error.html", code=e.code, msg=msgs.get(e.code, "Error")), e.code


# ============================================================== demo mode (for screenshots / trying it out)
def demo_helper(action, *args):
    a = list(args)
    if action == "apps-status":
        res = []
        for a in library():
            inst = a["id"] == "pythonforums"
            res.append({"id": a["id"], "installed": inst, "version": a["version"] if inst else "",
                        "state": "active" if inst else "not installed", "port": 8080,
                        "prefix": "forums" if a["id"] == "pythonforums" else a["id"],
                        "dir": FORUMS_DIR if inst else "/srv/apps/" + a["id"], "data": "data"})
        return {"ok": True, "apps": res}
    if action == "status-all":
        return {"ok": True, "services": {"forums": "active", "caddy": "active", "fail2ban": "active",
                                         "panel": "active", "ssh": "active", "ufw": "active",
                                         "reboot_required": False}}
    if action == "service":
        return {"ok": True, "out": "active" if a[0] == "status" else "Done: %s %s" % (a[0], a[1]),
                "active": "active", "enabled": "enabled"}
    if action == "logs":
        return {"ok": True, "out": "\n".join(
            "2026-12-01T%02d:%02d:11-05:00 tfserver waitress[812]: Serving on http://127.0.0.1:8080" % (9 + i // 6, i * 7 % 60)
            for i in range(12))}
    if action == "ufw" and a and a[0] != "status":
        return {"ok": True, "out": "Rule added", "safe_until": int(time.time()) + 90}
    if action == "ufw":
        return {"ok": True, "out": ("Status: active\n\n     To                         Action      From\n"
                                    "     --                         ------      ----\n"
                                    "[ 1] 22/tcp                     ALLOW IN    Anywhere\n"
                                    "[ 2] 80/tcp                     ALLOW IN    Anywhere\n"
                                    "[ 3] 443/tcp                    ALLOW IN    Anywhere\n"), "ssh_port": "22"}
    if action == "f2b":
        return {"ok": True, "out": "Status for the jail: sshd", "banned": ["203.0.113.45", "198.51.100.7"],
                "running": True}
    if action == "updates":
        if a[0] == "auto-status":
            return {"ok": True, "auto": True}
        return {"ok": True, "out": "openssl/resolute-security 3.5.4-1ubuntu2.1 amd64 [upgradable from: 3.5.4-1ubuntu2]",
                "count": 1, "security": 1}
    if action == "domains-apply":
        return {"ok": True, "out": "Saved. HTTPS certificates are requested automatically (can take a minute)."}
    if action == "domains-info":
        return {"ok": True, "forums_port": 8081}
    if action == "https-status":
        return {"ok": True, "sites": [
            {"domain": "tonyford.us", "has": True, "days": 71, "tip": ""},
            {"domain": "www.tonyford.us", "has": True, "days": 71, "tip": ""},
            {"domain": "gallery.tonyford.us", "has": False, "days": None,
             "tip": "Let's Encrypt couldn't reach this server. Check that the firewall lets in web (80) and HTTPS "
                    "(443), and that the DNS points to this server."}]}
    if action == "undo-list":
        now = int(time.time())
        return {"ok": True, "snapshots": [
            {"name": "2026-12-20_14-02-11-a1b2c3.tar.gz", "reason": "Before opening port 25565/tcp",
             "time": now - 120, "parts": ["firewall"]},
            {"name": "2026-12-20_13-40-02-d4e5f6.tar.gz", "reason": "Before saving domains", "time": now - 1440,
             "parts": ["web"]},
            {"name": "2026-12-19_22-15-45-0a1b2c.tar.gz", "reason": "Before changing custom rules for tonyford.us",
             "time": now - 60000, "parts": ["web"]},
            {"name": "2026-12-19_21-03-10-3d4e5f.tar.gz", "reason": "Before turning the brute-force blocker on",
             "time": now - 64000, "parts": ["blocker"]}]}
    if action == "undo":
        return {"ok": True, "out": "Firewall rules put back."}
    if action == "safemode":
        return {"ok": True, "out": "Kept. The firewall change stays." if a[0] == "confirm" else
                "The firewall change was undone. Firewall rules put back.", "pending": False}
    if action == "custom-rules":
        return {"ok": True, "out": "Custom rules saved for %s." % a[0]}
    if action == "backup":
        os.makedirs(BACKUP_DIR, exist_ok=True)
        name = "forums-%s-%s.tar.gz" % (time.strftime("%Y-%m-%d_%H-%M-%S"), a[-1] if a else "manual")
        import tarfile
        with tarfile.open(os.path.join(BACKUP_DIR, name), "w:gz") as t:
            info = tarfile.TarInfo("data/forums.db")
            payload = secrets.token_bytes(40000)
            info.size = len(payload)
            t.addfile(info, io.BytesIO(payload))
        return {"ok": True, "out": "Backup made: " + name, "name": name}
    return {"ok": True, "out": "(demo) %s done." % action}


def demo_job_lines(action):
    return ["Getting the latest package lists...", "Hit:1 http://archive.ubuntu.com/ubuntu resolute InRelease",
            "Reading package lists... Done", "", "Installing security updates...",
            "Packages that will be upgraded: openssl", "Writing log and dumping status now", "", "Finished."]


# ============================================================== command line
def cli():
    init_db()
    app.secret_key = secret_file("secret.key")
    cmd = sys.argv[1] if len(sys.argv) > 1 else "serve"
    if cmd == "serve":
        host = os.environ.get("TFPANEL_HOST", "127.0.0.1")
        port = int(os.environ.get("TFPANEL_PORT", "8090"))
        with app.app_context():
            if not db().execute("SELECT 1 FROM users").fetchone():
                print("First-time setup code: %s" % secret_file("setup-token.txt", 9), flush=True)
        from waitress import serve
        print("Tony Ford's Server Panel %s on http://%s:%d" % (VERSION, host, port), flush=True)
        serve(app, host=host, port=port, threads=6, ident="tfpanel", max_request_body_size=1024 ** 3)
    elif cmd == "daily-backup":
        ok_all = True
        with app.test_request_context():
            g.user = None
            res = helper("updates", "check", timeout=900)
            if res.get("ok"):
                set_setting("updates_count", res.get("count", 0))
                set_setting("updates_security", res.get("security", 0))
                set_setting("updates_list", res.get("out", "")[:20000])
                set_setting("updates_checked", int(time.time()))
            ids = [a["id"] for a in helper("apps-status").get("apps", []) if a.get("installed")]
            for app_id in ids:
                res = helper("backup", app_id, "daily", timeout=3600)
                print(res.get("out"))
                ok_all = ok_all and bool(res.get("ok"))
                if res.get("ok") and r2_conf()["auto"]:
                    try:
                        print(r2_upload_backup(r2_conf(), res["name"]))
                    except R2Error as e:
                        print(e)
                        set_setting("r2_last", time.strftime("%m/%d/%Y %I:%M %p ") + str(e))
                audit("Nightly backup of %s: %s" % (app_id, "ok" if res.get("ok") else "FAILED"))
            removed = prune_local(int(setting("keep_local", "14")))
            if removed:
                print("Removed %d old local backup(s)." % removed)
        sys.exit(0 if ok_all else 1)
    elif cmd in ("reset-password", "reset-2fa") and len(sys.argv) == 3:
        with app.app_context():
            u = db().execute("SELECT * FROM users WHERE username=?", (sys.argv[2],)).fetchone()
            if not u:
                sys.exit("No such user.")
            if cmd == "reset-password":
                import getpass
                pw = getpass.getpass("New password (12+ characters): ")
                if len(pw) < 12 or pw != getpass.getpass("Again: "):
                    sys.exit("Not changed: too short or didn't match.")
                db().execute("UPDATE users SET pw_hash=?, pw_version=pw_version+1 WHERE id=?",
                             (generate_password_hash(pw), u["id"]))
                db().execute("DELETE FROM attempts")
            else:
                secret = totp_new_secret()
                db().execute("UPDATE users SET totp_secret=?, pw_version=pw_version+1 WHERE id=?", (secret, u["id"]))
                print("New 2FA key (type it into your phone's authenticator app):\n\n    %s\n" % secret)
            db().commit()
            print("Done.")
    elif cmd == "setup-token":
        with app.app_context():
            if db().execute("SELECT 1 FROM users").fetchone():
                print("Setup is already finished.")
            else:
                print(secret_file("setup-token.txt", 9))
    else:
        print(__doc__)


# ============================================================== look (CSS) and small script (JS)
CSS = r"""
/* Tony Ford's Server Panel - Ironwake look: dark gunmetal, warm amber, big and clear. */
:root{color-scheme:dark;--page:#161514;--iron:#24221f;--iron2:#2d2a26;--edge:#4a453e;--edge2:#5d574e;
--text:#f1ece4;--muted:#c4bcb0;--amber:#f0a640;--amber2:#ffc670;--amber-bg:#f0a6401f;--ok:#7fdc9a;
--ok-bg:#7fdc9a1c;--bad:#ff8b7b;--bad-bg:#ff8b7b1f;--info:#8fc2ff;--r:14px;
--sans:"Segoe UI",system-ui,-apple-system,Roboto,Ubuntu,"Helvetica Neue",Arial,sans-serif;
--mono:"Cascadia Mono",Consolas,"DejaVu Sans Mono","Ubuntu Mono",monospace}
@media (prefers-color-scheme:light){:root{color-scheme:light;--page:#ece8e1;--iron:#fbf9f6;--iron2:#f3efe8;
--edge:#cfc7ba;--edge2:#b5ab9b;--text:#1e1b17;--muted:#4f4840;--amber:#9a5a00;--amber2:#7a4700;
--amber-bg:#9a5a0014;--ok:#1d7a3e;--ok-bg:#1d7a3e14;--bad:#b3261e;--bad-bg:#b3261e12;--info:#1f5fae}}
*{box-sizing:border-box}
html{font-size:19px}html.t0{font-size:16px}html.t2{font-size:22px}html.t3{font-size:26px}
body{margin:0;background:var(--page);color:var(--text);font:1rem/1.55 var(--sans)}
a{color:var(--amber2)}a:hover{color:var(--amber)}
:focus-visible{outline:3px solid var(--amber2);outline-offset:3px;border-radius:6px}
.top{display:flex;align-items:center;gap:16px;padding:14px 22px;border-bottom:3px solid #0006;
background:linear-gradient(180deg,#3a3631,#24211e 60%,#1c1a18);box-shadow:0 2px 0 #f0a64033 inset}
@media (prefers-color-scheme:light){.top{background:linear-gradient(180deg,#4a443c,#2f2b26);color:#f6f1ea}}
.brand{display:flex;align-items:center;gap:12px;color:#f6f1ea;text-decoration:none;font-weight:700;
font-size:1.25rem;letter-spacing:.3px}
.brand .mark{width:46px;height:46px;border-radius:10px;background:radial-gradient(circle at 35% 30%,#ffcf80,#f0a640 45%,#9b5d12);
display:grid;place-items:center;box-shadow:0 0 0 3px #00000055,0 0 16px #f0a64055}
.brand .mark svg{width:30px;height:30px;stroke:#2a1a05;fill:none;stroke-width:2.2;stroke-linecap:round;stroke-linejoin:round}
.brand small{display:block;font-weight:400;font-size:.72rem;color:#d9cfbf;letter-spacing:0}
.top .sp{flex:1}
.tsize{display:flex;gap:6px;align-items:center}
.tsize a{display:grid;place-items:center;min-width:48px;height:48px;padding:0 10px;border-radius:10px;
border:2px solid #6b6359;color:#f6f1ea;text-decoration:none;font-weight:700;background:#ffffff0d}
.tsize a.on{border-color:var(--amber2);background:#f0a64033}
.tsize .l0{font-size:15px}.tsize .l1{font-size:19px}.tsize .l2{font-size:23px}.tsize .l3{font-size:27px}
.wrap{display:grid;grid-template-columns:270px 1fr;min-height:calc(100vh - 80px)}
.preview{position:fixed;inset:0;background:#000000b3;display:grid;place-items:center;padding:20px;z-index:50}
.preview[hidden]{display:none}
.preview .card{max-width:640px;width:100%;border:3px solid var(--amber);box-shadow:0 10px 40px #000a}
.preview .lead{font-size:1.15rem;color:var(--text)}
.hint.bad{color:var(--bad);font-weight:700}
.hint .ico{width:1.2em;height:1.2em;vertical-align:-.25em}
.safe{border:3px solid var(--amber);background:var(--amber-bg)}
.safe h2{display:flex;align-items:center;gap:10px;color:var(--amber2)}
.safe .count{font-size:1.4rem;color:var(--amber2)}
.padlock-ok{color:var(--ok);font-weight:700}.padlock-bad{color:var(--bad);font-weight:700}
.tip{margin:6px 0 0;padding:10px 12px;border-left:4px solid var(--amber);background:var(--amber-bg);border-radius:8px}
textarea.code{font-family:var(--mono);font-size:.9rem;min-height:9em}
details.adv summary{cursor:pointer;font-weight:700;padding:8px 0}
nav.side{padding:18px 14px;border-right:2px solid var(--edge);background:var(--iron)}
nav.side a,nav.side button{display:flex;align-items:center;gap:14px;width:100%;padding:13px 14px;margin:0 0 8px;
border-radius:12px;color:var(--text);text-decoration:none;font:600 1.02rem var(--sans);border:2px solid transparent;
background:none;cursor:pointer;text-align:left}
nav.side a:hover,nav.side button:hover{background:var(--iron2);border-color:var(--edge)}
nav.side a.on{background:var(--amber-bg);border-color:var(--amber);color:var(--amber2)}
.ico{width:28px;height:28px;flex:none;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
main{padding:26px 30px 40px;max-width:1250px;width:100%}
h1{font-size:1.8rem;margin:0 0 6px}h2{font-size:1.3rem;margin:0 0 12px}h3{font-size:1.08rem;margin:18px 0 8px}
.lead{color:var(--muted);margin:0 0 22px;max-width:60em}
.card{background:var(--iron);border:2px solid var(--edge);border-radius:var(--r);padding:20px 22px;margin:0 0 20px;
box-shadow:0 2px 0 #0000002e,inset 0 1px 0 #ffffff0d;position:relative}
.card.rivets:before,.card.rivets:after{content:"";position:absolute;top:10px;width:9px;height:9px;border-radius:50%;
background:radial-gradient(circle at 35% 35%,#9a9187,#4b453e);box-shadow:0 1px 1px #0008}
.card.rivets:before{left:10px}.card.rivets:after{right:10px}
.grid{display:grid;gap:20px;grid-template-columns:repeat(auto-fit,minmax(240px,1fr))}
.tile .label{color:var(--muted);font-weight:600;font-size:.92rem;text-transform:uppercase;letter-spacing:.6px}
.tile .big{font-size:2.1rem;font-weight:700;line-height:1.2;margin:4px 0}
.tile .sub{color:var(--muted)}
.bar{height:18px;border-radius:9px;background:#0000003d;border:1px solid var(--edge);overflow:hidden;margin:10px 0 6px}
.bar i{display:block;height:100%;width:0;background:linear-gradient(90deg,#c97a17,#f0a640,#ffd08a);transition:width .6s}
.bar.hot i{background:linear-gradient(90deg,#c0392b,#ff8b7b)}
.pill{display:inline-flex;align-items:center;gap:8px;padding:4px 14px;border-radius:999px;font-weight:700;font-size:.95rem;
border:2px solid currentColor}
.pill:before{content:"";width:12px;height:12px;border-radius:50%;background:currentColor}
.pill.ok{color:var(--ok);background:var(--ok-bg)}.pill.bad{color:var(--bad);background:var(--bad-bg)}
.pill.warn{color:var(--amber2);background:var(--amber-bg)}
.svc{display:flex;justify-content:space-between;align-items:center;padding:10px 0;border-bottom:1px solid var(--edge);gap:10px}
.svc:last-child{border-bottom:0}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:10px;min-height:56px;padding:10px 24px;
border-radius:12px;border:2px solid var(--edge2);background:var(--iron2);color:var(--text);font:700 1.02rem var(--sans);
cursor:pointer;text-decoration:none;margin:4px 8px 4px 0}
.btn:hover{border-color:var(--amber);color:var(--text)}
.btn.main{background:linear-gradient(180deg,#ffc670,#f0a640 55%,#c97a17);color:#241503;border-color:#7a4a0c}
.btn.main:hover{filter:brightness(1.07)}
.btn.danger{border-color:var(--bad);color:var(--bad)}
.btn.small{min-height:44px;padding:6px 16px;font-size:.92rem}
.btn .ico{width:24px;height:24px}
form.inline{display:inline}
label{display:block;font-weight:600;margin:14px 0 6px}
.hint{color:var(--muted);font-size:.9rem;margin:4px 0 0}
input[type=text],input[type=password],input[type=email],input[type=number],textarea,select{width:100%;max-width:560px;
padding:13px 14px;font:1rem var(--sans);color:var(--text);background:var(--page);border:2px solid var(--edge2);border-radius:10px}
input:focus,textarea:focus,select:focus{border-color:var(--amber);outline:none}
input.code{font:700 1.6rem var(--mono);letter-spacing:8px;max-width:260px;text-align:center}
textarea{max-width:none;font-family:var(--mono);font-size:.92rem;line-height:1.5}
textarea.editor{min-height:60vh}
.check{display:flex;gap:12px;align-items:center;font-weight:600;margin:14px 0}
.check input{width:28px;height:28px;accent-color:var(--amber)}
input[type=file]{font-size:1rem;padding:10px 0}
input[type=file]::file-selector-button{font:700 1rem var(--sans);padding:12px 18px;border-radius:10px;border:2px solid var(--edge2);
background:var(--iron2);color:var(--text);margin-right:12px;cursor:pointer}
.flash{padding:16px 20px;border-radius:12px;margin:0 0 18px;border:2px solid;font-weight:600;white-space:pre-line}
.flash.ok{border-color:var(--ok);background:var(--ok-bg)}.flash.error{border-color:var(--bad);background:var(--bad-bg)}
.flash.info{border-color:var(--info);background:#8fc2ff14}
pre.log{background:#0d0c0b;color:#e8e2d8;border:2px solid var(--edge);border-radius:12px;padding:16px;font:.86rem/1.55 var(--mono);
overflow:auto;max-height:65vh;white-space:pre-wrap;word-break:break-word;margin:0}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:12px 10px;border-bottom:1px solid var(--edge);vertical-align:middle}
th{color:var(--muted);font-size:.88rem;text-transform:uppercase;letter-spacing:.5px}
td.num{white-space:nowrap;color:var(--muted)}
tr:hover td{background:#ffffff06}
.fname{display:flex;align-items:center;gap:10px;font-weight:600;word-break:break-all}
.fname .ico{width:26px;height:26px;color:var(--amber)}
.crumbs{font-size:1.05rem;margin:0 0 14px}.crumbs a{font-weight:600}
.tabs{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 16px}
.tabs a{padding:10px 16px;border-radius:10px;border:2px solid var(--edge);text-decoration:none;color:var(--text);font-weight:600}
.tabs a.on{border-color:var(--amber);background:var(--amber-bg);color:var(--amber2)}
.codes{display:grid;grid-template-columns:repeat(2,minmax(0,220px));gap:10px;font:700 1.25rem var(--mono);margin:12px 0}
.codes span{padding:10px;border:2px dashed var(--edge2);border-radius:10px;text-align:center}
.qr{background:#fff;display:inline-block;padding:6px;border-radius:12px}.qr svg{display:block;max-width:100%;height:auto}
.secret{font:700 1.15rem var(--mono);letter-spacing:2px;word-break:break-all;background:var(--page);padding:10px 14px;
border-radius:10px;border:2px solid var(--edge);display:inline-block}
.auth{max-width:620px;margin:40px auto;padding:0 16px}
.foot{padding:22px;text-align:center;color:var(--muted);font-size:.9rem;border-top:2px solid var(--edge)}
.foot a{color:var(--muted)}
.row{display:flex;flex-wrap:wrap;gap:10px;align-items:end}
.row > div{flex:1;min-width:220px}
.dns-good{color:var(--ok);font-weight:700}.dns-bad{color:var(--bad);font-weight:700}.dns-cf{color:var(--info);font-weight:700}
.danger-zone{border-color:var(--bad)}
.drop{border:2px dashed var(--edge);border-radius:10px;padding:18px;margin:8px 0 12px;text-align:center}.drop.over{border-color:var(--amber);background:rgba(255,170,60,.08)}.drop input{display:block;margin:10px auto 0}
.app-head{display:flex;gap:14px;align-items:center;margin-bottom:6px}.app-head h2{margin:0}
.big-ico{width:52px;height:52px;color:var(--amber);flex:none}
details{margin-top:14px;border-top:1px solid var(--edge);padding-top:10px}
summary{cursor:pointer;font-weight:700;padding:8px 0;color:var(--amber2)}
.big.mid{font-size:1.5rem}.mt{margin-top:14px}.nowrap{white-space:nowrap}.breakall{word-break:break-all}
@media (max-width:900px){.wrap{grid-template-columns:1fr}nav.side{border-right:0;border-bottom:2px solid var(--edge);
display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:8px}nav.side a,nav.side button{margin:0}
main{padding:20px 16px 36px}.brand small{display:none}.top{flex-wrap:wrap;padding:12px 16px}}
"""

JS = r"""
(function(){
  // Before buttons marked data-confirm: show what will happen in a big box on the page (no pop-up window).
  // data-undo="1" adds "you can put it back", data-undo="0" adds "this can't be undone".
  var pv = document.getElementById('preview'), pending = null;
  function closePv(){ if (pv) pv.hidden = true; if (pending && pending.btn) pending.btn.focus(); pending = null; }
  if (pv) {
    document.getElementById('pv-no').addEventListener('click', closePv);
    document.getElementById('pv-yes').addEventListener('click', function(){
      var p = pending; pv.hidden = true; pending = null; if (!p) return;
      p.form.setAttribute('data-ok', '1');
      if (p.form.requestSubmit) p.form.requestSubmit(p.btn || undefined); else p.form.submit();
    });
    document.addEventListener('keydown', function(e){ if (e.key === 'Escape' && !pv.hidden) closePv(); });
  }
  document.addEventListener('submit', function(e){
    var b = e.submitter || e.target.querySelector('[data-confirm]');
    var src = (b && b.getAttribute('data-confirm')) ? b : e.target;
    var msg = src.getAttribute('data-confirm');
    if (msg && pv && e.target.getAttribute('data-ok') !== '1') {
      e.preventDefault();
      pending = {form: e.target, btn: b};
      document.getElementById('pv-what').textContent = msg;
      var u = src.getAttribute('data-undo');
      document.getElementById('pv-undo').hidden = u !== '1';
      document.getElementById('pv-never').hidden = u !== '0';
      pv.hidden = false; document.getElementById('pv-yes').focus();
      return;
    }
    e.target.removeAttribute('data-ok');
    var btns = e.target.querySelectorAll('button');
    setTimeout(function(){ btns.forEach(function(x){ x.disabled = true; }); }, 10);
    if (b && b.getAttribute('data-busy')) b.textContent = b.getAttribute('data-busy');
  });
  // drag and drop onto [data-drop] boxes fills their file input
  document.querySelectorAll('[data-drop]').forEach(function(z){
    var inp = z.querySelector('input[type=file]');
    ['dragenter','dragover'].forEach(function(t){ z.addEventListener(t, function(e){ e.preventDefault(); z.classList.add('over'); }); });
    ['dragleave','drop'].forEach(function(t){ z.addEventListener(t, function(e){ e.preventDefault(); z.classList.remove('over'); }); });
    z.addEventListener('drop', function(e){ if (inp && e.dataTransfer.files.length) { inp.files = e.dataTransfer.files;
      var b = z.querySelector('b'); if (b) b.textContent = e.dataTransfer.files.length + ' file(s) ready, press Upload'; } });
  });
  function setBar(name, pct){
    var el = document.querySelector('[data-bar="'+name+'"]'); if(!el) return;
    el.querySelector('i').style.width = Math.min(100, pct) + '%';
    el.classList.toggle('hot', pct >= 90);
  }
  function setText(name, val){ var el = document.querySelector('[data-stat="'+name+'"]'); if(el) el.textContent = val; }
  if (document.querySelector('[data-live-stats]')) {
    var tick = function(){
      fetch('/api/stats', {headers:{'X-Active': document.hidden ? '0' : '1'}}).then(function(r){
        if (r.status === 401) { location.href = '/login'; return null; } return r.json();
      }).then(function(s){
        if(!s) return;
        setText('cpu', s.cpu + '%'); setBar('cpu', s.cpu);
        setText('load', 'Load ' + s.load.join(' / ') + ' on ' + s.cores + ' cores');
        setText('mem', s.mem_pct + '%'); setText('mem-h', s.h.mem); setBar('mem', s.mem_pct);
        setText('disk', s.disk_pct + '%'); setText('disk-h', s.h.disk); setBar('disk', s.disk_pct);
        setText('net-in', s.h.net_in); setText('net-out', s.h.net_out); setText('month', s.h.month);
        setText('uptime', s.uptime); setText('clock', s.time);
      }).catch(function(){});
    };
    tick(); setInterval(tick, 5000);
  }
  var safe = document.querySelector('.safe[data-until]');
  if (safe) {
    var until = parseInt(safe.getAttribute('data-until'), 10), cnt = safe.querySelector('[data-count]');
    var t = function(){
      var left = Math.max(0, Math.round(until - Date.now() / 1000));
      cnt.textContent = left;
      if (left <= 0) { setTimeout(function(){ location.reload(); }, 3000); return; }
      setTimeout(t, 1000);
    };
    t();
  }
  var job = document.querySelector('[data-job]');
  if (job) {
    var id = job.getAttribute('data-job'), next = 0, out = document.getElementById('job-out');
    var poll = function(){
      fetch('/api/job/' + id + '?since=' + next, {headers:{'X-Active':'1'}}).then(function(r){ return r.json(); }).then(function(d){
        if (d.lines.length) { out.textContent += d.lines.join('\n') + '\n'; out.scrollTop = out.scrollHeight; }
        next = d.next;
        if (d.done) {
          var st = document.getElementById('job-state');
          st.className = 'pill ' + (d.ok ? 'ok' : 'bad'); st.textContent = d.ok ? 'Finished' : 'Finished with a problem';
          document.getElementById('job-after').hidden = false;
        } else setTimeout(poll, 1200);
      }).catch(function(){ setTimeout(poll, 3000); });
    };
    poll();
  }
})();
"""

# ============================================================== pages (Jinja templates)
T = {}
T["base.html"] = """<!doctype html>
<html lang="en" class="t{{ tsize }}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{% block title %}{% endblock %} - Tony Ford's Server Panel</title>
<link rel="icon" href="/favicon.ico"><link rel="stylesheet" href="/static/panel.css?v={{ VERSION }}">
</head><body>
<header class="top">
  <a class="brand" href="/"><span class="mark"><svg viewBox="0 0 24 24"><path d="M4 9h11l3 3h-5v3l-2 3H8l2-3v-3H4z"/><path d="M6 21h10"/></svg></span>
  <span>Tony Ford's Server Panel<small>{% if DEMO %}DEMO MODE &middot; {% endif %}Your server, made simple</small></span></a>
  <span class="sp"></span>
  <span class="tsize" aria-label="Text size">
    {% for n in ["0","1","2","3"] %}<a class="l{{ n }}{% if tsize == n %} on{% endif %}" href="/textsize/{{ n }}?next={{ request.path|urlencode }}" title="Text size {{ loop.index }}">A</a>{% endfor %}
  </span>
</header>
{% if user %}
<div class="wrap">
<nav class="side">
  {% for ep, label, ic in NAV %}
  <a href="{{ url_for(ep) }}" class="{% if (request.endpoint or '') == ep or (request.endpoint or '').startswith(ep ~ '_') or (ep == 'files' and request.endpoint in ('file_edit','trash')) %}on{% endif %}">{{ icon(ic) }}{{ label }}</a>
  {% endfor %}
  <form method="post" action="/logout"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
  <button type="submit">{{ icon('out') }}Sign out</button></form>
</nav>
<main>
{% if safe_until %}<div class="safe card" role="alert" data-until="{{ safe_until }}">
<h2>{{ icon('shield') }}You just changed the firewall</h2>
<p class="lead">Can you see this page? Then everything still works. Press <b>Keep it</b>.<br>
If you do nothing, the change is undone by itself in <b class="count" data-count>{{ 90 }}</b> seconds, so you can never get locked out.</p>
<form class="inline" method="post" action="/safemode"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="next" value="{{ request.path }}">
<button class="btn main" name="do" value="keep">{{ icon('shield') }}Keep it</button>
<button class="btn" name="do" value="undo">{{ icon('undo') }}Undo it now</button></form></div>{% endif %}
{% for cat, msg in get_flashed_messages(with_categories=true) %}<div class="flash {{ cat }}" role="status">{{ msg }}</div>{% endfor %}
{% block body %}{% endblock %}
</main></div>
{% else %}
<div class="auth">
{% for cat, msg in get_flashed_messages(with_categories=true) %}<div class="flash {{ cat }}" role="status">{{ msg }}</div>{% endfor %}
{% block auth %}{% endblock %}
</div>
{% endif %}
<footer class="foot">Tony Ford's Server Panel {{ VERSION }} &middot; By Anthony W. Ford, Jr. (Tony Ford) &amp; AI Team &middot; <a href="https://tonyford.us" target="_blank" rel="noopener">TonyFord.us</a></footer>
<div class="preview" id="preview" hidden role="dialog" aria-modal="true" aria-labelledby="pv-title">
<div class="card rivets"><h2 id="pv-title">Before you do this</h2>
<p class="lead" id="pv-what"></p>
<p id="pv-undo" class="hint" hidden>{{ icon('undo') }} You can put it back on the <b>Undo changes</b> page.</p>
<p id="pv-never" class="hint bad" hidden>This can't be undone.</p>
<p><button type="button" class="btn main" id="pv-yes">Yes, do it</button>
<button type="button" class="btn" id="pv-no">Cancel</button></p></div></div>
<script src="/static/panel.js?v={{ VERSION }}"></script>
</body></html>"""

T["setup.html"] = """{% extends "base.html" %}{% block title %}First-time setup{% endblock %}{% block auth %}
<div class="card rivets"><h1>Welcome!</h1>
<p class="lead">Let's make your panel account. This only happens once.</p>
{% if error %}<div class="flash error">{{ error }}</div>{% endif %}
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<label for="token">Setup code</label><input type="text" id="token" name="token" autocomplete="off" required>
<p class="hint">It was shown when the panel was installed. Over SSH: <code>sudo tfpanel setup-token</code></p>
<label for="u">Pick a username</label><input type="text" id="u" name="username" autocomplete="username" required>
<label for="p">Pick a password</label><input type="password" id="p" name="password" autocomplete="new-password" required>
<p class="hint">At least 12 characters. A short sentence you'll remember is perfect.</p>
<label for="p2">Type the password again</label><input type="password" id="p2" name="password2" autocomplete="new-password" required>
<p><button class="btn main" type="submit">Next: phone code</button></p></form></div>{% endblock %}"""

T["setup2fa.html"] = """{% extends "base.html" %}{% block title %}Phone code{% endblock %}{% block auth %}
<div class="card rivets"><h1>Add your phone code</h1>
<p class="lead">This keeps strangers out even if they guess your password. Open an authenticator app on your phone
(Google Authenticator, Microsoft Authenticator, Authy, or 2FAS), tap <b>+</b>, and scan this square.</p>
{% if error %}<div class="flash error">{{ error }}</div>{% endif %}
{% if qr %}<p class="qr">{{ qr }}</p>{% endif %}
<p class="hint">Can't scan? Choose "enter a key" in the app and type this:</p><p class="secret">{{ secret }}</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<label for="c">Type the 6-digit code the app shows</label>
<input class="code" type="text" id="c" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" required autofocus>
<p><button class="btn main" type="submit">Finish</button></p></form></div>{% endblock %}"""

T["recovery.html"] = """{% extends "base.html" %}{% block title %}Recovery codes{% endblock %}
{% block body %}{% include "recovery_inner.html" %}{% endblock %}{% block auth %}{% include "recovery_inner.html" %}{% endblock %}"""
T["recovery_inner.html"] = """<div class="card rivets"><h1>{% if first %}All set! {% endif %}Save these recovery codes</h1>
<p class="lead">If you ever lose your phone, each of these codes lets you sign in once instead of the 6-digit code.
Write them on paper or save them somewhere private. They will not be shown again.</p>
<div class="codes">{% for c in codes %}<span>{{ c }}</span>{% endfor %}</div>
<p><a class="btn main" href="/">I saved them, go to my panel</a></p></div>"""

T["login.html"] = """{% extends "base.html" %}{% block title %}Sign in{% endblock %}{% block auth %}
<div class="card rivets"><h1>Sign in</h1>
{% if error %}<div class="flash error">{{ error }}</div>{% endif %}
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<label for="u">Username</label><input type="text" id="u" name="username" autocomplete="username" required autofocus>
<label for="p">Password</label><input type="password" id="p" name="password" autocomplete="current-password" required>
<p><button class="btn main" type="submit">Next</button></p></form></div>{% endblock %}"""

T["login2fa.html"] = """{% extends "base.html" %}{% block title %}Phone code{% endblock %}{% block auth %}
<div class="card rivets"><h1>Phone code</h1>
<p class="lead">Open your authenticator app and type the 6-digit code for Tony Ford's Server Panel.</p>
{% if error %}<div class="flash error">{{ error }}</div>{% endif %}
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<label for="c">6-digit code</label>
<input class="code" type="text" id="c" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="13" required autofocus>
<p class="hint">Lost your phone? Type one of your recovery codes here instead.</p>
<p><button class="btn main" type="submit">Sign in</button></p></form></div>{% endblock %}"""

T["dashboard.html"] = """{% extends "base.html" %}{% block title %}Home{% endblock %}{% block body %}
<h1>Hi {{ user.username }}!</h1>
<p class="lead">Here's how your server is doing. These numbers update by themselves. Server time: <b data-stat="clock">{{ s.time }}</b></p>
<div class="grid" data-live-stats>
  <div class="card tile rivets"><div class="label">Processor</div><div class="big" data-stat="cpu">{{ s.cpu }}%</div>
    <div class="bar" data-bar="cpu"><i></i></div><div class="sub" data-stat="load">Load {{ s.load|join(' / ') }} on {{ s.cores }} cores</div></div>
  <div class="card tile rivets"><div class="label">Memory</div><div class="big" data-stat="mem">{{ s.mem_pct }}%</div>
    <div class="bar" data-bar="mem"><i></i></div><div class="sub" data-stat="mem-h">{{ s.mem.used|human }} of {{ s.mem.total|human }}</div></div>
  <div class="card tile rivets"><div class="label">Disk space</div><div class="big" data-stat="disk">{{ s.disk_pct }}%</div>
    <div class="bar" data-bar="disk"><i></i></div><div class="sub" data-stat="disk-h">{{ s.disk.used|human }} of {{ s.disk.total|human }}</div></div>
  <div class="card tile rivets"><div class="label">Traffic right now</div>
    <div class="big mid">In <span data-stat="net-in">0 B/s</span><br>Out <span data-stat="net-out">0 B/s</span></div>
    <div class="sub">This month: <span data-stat="month">{% if s.month %}{{ s.month.rx|human }} in, {{ s.month.tx|human }} out{% else %}{{ s.net.rx|human }} in, {{ s.net.tx|human }} out (since restart){% endif %}</span></div></div>
</div>
<div class="grid">
  <div class="card rivets"><h2>Services</h2>
    {% set names = [("forums","Forums"),("caddy","Web server + HTTPS"),("ufw","Firewall"),("fail2ban","Brute-force blocker"),("ssh","SSH (remote access)")] %}
    {% for key, label in names %}{% set st = services.get(key, 'unknown') %}
    <div class="svc"><span>{{ label }}</span><span class="pill {{ 'ok' if st == 'active' else 'bad' }}">{% if key == 'ufw' %}{{ 'On' if st == 'active' else 'Off' }}{% else %}{{ 'Running' if st == 'active' else ('Off' if st in ('inactive','failed') else st|capitalize) }}{% endif %}</span></div>{% endfor %}
    {% for a in apps %}<div class="svc"><span>{{ a.name }}</span><span class="pill {{ 'ok' if a.state == 'active' else 'bad' }}">{{ 'Running' if a.state == 'active' else 'Off' }}</span></div>{% endfor %}
    {% if services.get('reboot_required') %}<p class="flash info mt">Updates need a server restart. Go to <a href="/updates">Updates</a>.</p>{% endif %}
  </div>
  <div class="card rivets"><h2>At a glance</h2>
    <div class="svc"><span>Up for</span><b data-stat="uptime">{{ s.uptime }}</b></div>
    <div class="svc"><span>Forums version</span><b>{{ fv or 'Not installed yet' }}</b></div>
    <div class="svc"><span>Last backup</span><b>{% if last_backup %}{{ last_backup.mtime|when }}{% else %}None yet{% endif %}</b></div>
    <div class="svc"><span>Updates waiting</span><b>{{ pending }}</b></div>
    <div class="svc"><span>R2 storage used</span><b>{% if r2.account %}{{ r2_used|human }} of {{ r2.cap_gb }} GB limit{% else %}Not set up{% endif %}</b></div>
    <div class="svc"><span>Server address</span><b>{{ ips|join(', ') or 'unknown' }}</b></div>
  </div>
</div>
<div class="card"><h2>Quick buttons</h2>
<form class="inline" method="post" action="/forums"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<button class="btn main" name="do" value="restart" data-busy="Restarting...">{{ icon('power') }}Restart forums</button></form>
<form class="inline" method="post" action="/backups"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<button class="btn" name="do" value="now" data-busy="Backing up...">{{ icon('backup') }}Back up now</button></form>
<a class="btn" href="/updates">{{ icon('update') }}Check for updates</a>
<form class="inline" method="post" action="/quick"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<button class="btn" name="do" value="web-restart" data-busy="Restarting..." data-confirm="Restart the web server? Sites blink off for a second.">{{ icon('globe') }}Restart web server</button></form>
<form class="inline" method="post" action="/quick"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<button class="btn danger" name="do" value="reboot" data-busy="Restarting..." data-confirm="Restart the whole server? Every site and the panel are offline for about 2 minutes, then come back by themselves.">{{ icon('power') }}Restart server</button></form>
</div>
{% endblock %}"""

T["forums.html"] = """{% extends "base.html" %}{% block title %}Forums{% endblock %}{% block body %}
<h1>Forums</h1><p class="lead">Start, stop, restart, or update your Python Forums. Other apps live on the <a href="/apps">Apps</a> page.</p>
<div class="card rivets"><h2>Status</h2>
<p><span class="pill {{ 'ok' if st.active == 'active' else 'bad' }}">{{ 'Running' if st.active == 'active' else 'Not running' }}</span>
&nbsp; Version <b>{{ fv or 'not installed yet' }}</b>
{% if doms %}&nbsp; &middot; <a href="https://{{ doms[0] }}" target="_blank" rel="noopener">Open my forums</a>{% endif %}</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<button class="btn main" name="do" value="restart" data-busy="Restarting...">Restart</button>
<button class="btn" name="do" value="start">Start</button>
<button class="btn danger" name="do" value="stop" data-confirm="Stop the forums? Visitors will see an error until you start them again.">Stop</button>
</form></div>
<div class="card rivets"><h2>{{ 'Update' if fv else 'Install' }} the forums</h2>
<p>Pick the <b>PythonForums-...-source.zip</b> file and press the button. A backup is made first, your posts and members stay as they are, and the forums restart by themselves.</p>
<form method="post" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<input type="file" name="zip" accept=".zip" required><br>
<button class="btn main" name="do" value="upload" data-busy="Uploading...">{{ icon('update') }}{{ 'Update' if fv else 'Install' }} forums</button></form></div>
<div class="card"><h2>Latest forum messages</h2><pre class="log">{{ logs }}</pre>
<p><a href="/logs?src=forums">See more</a></p></div>
{% endblock %}"""

T["domains.html"] = """{% extends "base.html" %}{% block title %}Domains & HTTPS{% endblock %}{% block body %}
<h1>Domains &amp; HTTPS</h1>
<p class="lead">Type your domain and press Save. The free padlock (HTTPS certificate from Let's Encrypt) is set up and renewed automatically.</p>
<div class="card rivets"><h2>Before you start</h2>
<p>At your domain company (or Cloudflare DNS), add an <b>A record</b> for your domain that points to this server:
<b class="secret">{{ ips|join(', ') or 'unknown' }}</b></p>
<p class="hint">If the domain is on Cloudflare, leave the cloud grey ("DNS only") until the padlock works, then you can turn it orange and set SSL to "Full (strict)".</p>
<p><a class="btn small" href="/domains?check=1">Check my DNS and padlocks</a></p>
{% if checks %}<table><tr><th>Domain</th><th>Points to</th><th>DNS</th><th>Padlock (HTTPS)</th></tr>
{% for c in checks %}<tr><td>{{ c.domain }}</td><td class="num">{{ c.found|join(', ') or 'nothing' }}</td>
<td>{% if c.state == 'good' %}<span class="dns-good">Ready</span>{% elif c.state == 'cloudflare' %}<span class="dns-cf">Through Cloudflare (fine if orange cloud)</span>{% elif c.state == 'missing' %}<span class="dns-bad">Not set up yet</span>{% else %}<span class="dns-bad">Points somewhere else</span>{% endif %}</td>
<td>{% if c.has %}<span class="padlock-ok">Working</span>{% if c.days is not none %}<br><span class="hint">renews by itself, {{ c.days }} days left</span>{% endif %}{% else %}<span class="padlock-bad">Not yet</span>{% endif %}</td></tr>
{% if c.tip %}<tr><td colspan="4"><p class="tip"><b>{{ c.domain }}:</b> {{ c.tip }}</p></td></tr>{% endif %}{% endfor %}</table>{% endif %}
</div>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<div class="card rivets"><h2>Main site address</h2>
<label for="fd">Domains for your main site (one per line)</label>
<textarea id="fd" name="forums_domains" rows="3" placeholder="example.com&#10;www.example.com">{{ (cfg.get('forums', {}).get('domains') or [])|join('\n') }}</textarea>
<label class="check"><input type="checkbox" name="redirect_www" value="1" {% if cfg.get('forums', {}).get('redirect_www', true) %}checked{% endif %}> Send www.example.com to example.com</label>
<label class="check"><input type="checkbox" name="forums_cf" value="1" {% if cfg.get('forums', {}).get('cloudflare') %}checked{% endif %}> This domain uses Cloudflare's orange cloud</label>
<p class="hint">Tick this only if the orange cloud is on. (The forums are set to read visitors' real addresses from the web server automatically.)</p>
<details class="adv"><summary>Advanced: which program answers this address</summary>
<label for="fp">Port of the main site program (now {{ main_port }})</label>
<input type="text" id="fp" name="forums_port" inputmode="numeric" value="{{ cfg.get('forums', {}).get('port') or '' }}" placeholder="{{ main_port }}">
<p class="hint">Leave empty to keep what works now ({{ main_port }}). Python Forums uses 8080. Change it only if you know your site runs on another port.</p></details>
<label for="em">Email for certificate notices (optional)</label>
<input type="email" id="em" name="email" value="{{ cfg.get('email', '') }}">
</div>
{% for a in apps %}<div class="card rivets"><h2>{{ a.name }} address</h2>
<label for="ad_{{ a.id }}">Domains for {{ a.name }} (one per line)</label>
<textarea id="ad_{{ a.id }}" name="app_{{ a.id }}" rows="2" placeholder="gallery.example.com">{{ ((cfg.get('apps') or {}).get(a.id, {}).get('domains') or [])|join('\n') }}</textarea>
<label class="check"><input type="checkbox" name="appcf_{{ a.id }}" value="1" {% if (cfg.get('apps') or {}).get(a.id, {}).get('cloudflare') %}checked{% endif %}> This address uses Cloudflare's orange cloud</label>
</div>{% endfor %}
<div class="card rivets danger-zone"><h2>Reach this panel from the internet</h2>
<p>Right now the panel can be opened only through the safe SSH tunnel. Turning this on lets you open it from any browser at its own address, protected by your password, phone code and the lockout. For even more safety, put Cloudflare Access in front of it (see the guide).</p>
<label class="check"><input type="checkbox" name="panel_on" value="1" {% if cfg.get('panel', {}).get('domains') %}checked{% endif %}> Yes, give the panel its own web address</label>
<label for="pd">Panel address</label>
<input type="text" id="pd" name="panel_domain" placeholder="panel.example.com" value="{{ (cfg.get('panel', {}).get('domains') or [''])[0] }}">
<label class="check"><input type="checkbox" name="panel_cf" value="1" {% if cfg.get('panel', {}).get('cloudflare') %}checked{% endif %}> This address uses Cloudflare's orange cloud</label>
</div>
<p><button class="btn main" type="submit" name="do" value="save" data-busy="Saving..." data-confirm="Save these addresses? The web server reloads (sites blink for a second) and new padlocks are requested." data-undo="1">{{ icon('globe') }}Save domains</button></p>
</form>
{% if rules %}<div class="card rivets" id="rules"><h2>Custom rules (for experts)</h2>
<p>Extra web server (Caddy) rules for one site, like a redirect or a header. Panel updates never change these.
If a rule is wrong, the web server refuses it and your site keeps working as before.</p>
{% for d, text in rules.items() %}<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<input type="hidden" name="do" value="custom"><input type="hidden" name="domain" value="{{ d }}">
<label for="r_{{ loop.index }}">Rules for <b>{{ d }}</b></label>
<textarea class="code" id="r_{{ loop.index }}" name="rules" rows="6" spellcheck="false" placeholder="redir /old-page /new-page 301">{{ text }}</textarea>
<p><button class="btn" type="submit" data-busy="Checking..." data-confirm="Save these rules for {{ d }}? The web server checks them first. If they work, the site reloads (it blinks for a second)." data-undo="1">Save rules for {{ d }}</button></p></form>{% endfor %}
</div>{% endif %}
{% endblock %}"""

T["security.html"] = """{% extends "base.html" %}{% block title %}Security{% endblock %}{% block body %}
<h1>Security</h1><p class="lead">The firewall only lets in the doors you choose. The brute-force blocker bans anyone who keeps guessing passwords.</p>
<div class="grid">
<div class="card rivets"><h2>Firewall</h2>
<p><span class="pill {{ 'ok' if fw_on else 'bad' }}">{{ 'On' if fw_on else 'Off' }}</span></p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
{% if fw_on %}<button class="btn danger" name="do" value="fw-off" data-confirm="Turn the firewall off? Every port is open until you turn it on again. If the panel stops answering, the change undoes itself in 90 seconds." data-undo="1">Turn off</button>
{% else %}<button class="btn main" name="do" value="fw-on" data-confirm="Turn the firewall on? Only SSH, web (80), HTTPS (443) and doors you opened stay open. If the panel stops answering, it undoes itself in 90 seconds." data-undo="1">Turn on</button>{% endif %}</form>
<p class="hint">SSH (port {{ fw.get('ssh_port', '22') }}), web (80) and HTTPS (443) always stay open, so you can't lock yourself out.</p></div>
<div class="card rivets"><h2>Brute-force blocker</h2>
<p><span class="pill {{ 'ok' if f2b.get('running') else 'bad' }}">{{ 'On' if f2b.get('running') else 'Off' }}</span></p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
{% if f2b.get('running') %}<button class="btn danger" name="do" value="f2b-off" data-confirm="Turn the brute-force blocker off? People guessing SSH passwords won't be banned anymore." data-undo="1">Turn off</button>
{% else %}<button class="btn main" name="do" value="f2b-on">Turn on</button>{% endif %}</form>
<p class="hint">5 wrong SSH passwords in 10 minutes = banned for 1 hour.</p>
{% if f2b.get('banned') %}<h3>Banned right now</h3>
{% for ip in f2b.banned %}<form class="svc" method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="arg" value="{{ ip }}">
<span>{{ ip }}</span><button class="btn small" name="do" value="unban">Unban</button></form>{% endfor %}{% endif %}</div>
</div>
<div class="card rivets"><h2>Open or close a door (port)</h2>
<p class="hint">Only needed for extra programs. The forums need nothing extra.</p>
<form method="post" class="row"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<div><label for="port">Port, like 25565 or 25565/udp</label><input type="text" id="port" name="arg"></div>
<div><button class="btn" name="do" value="port-open" data-confirm="Open this door (port)? Programs on the server can be reached through it from the internet. Safe mode undoes it in 90 seconds if the panel stops answering." data-undo="1">Open</button><button class="btn danger" name="do" value="port-close" data-confirm="Close this door (port)? Anything using it stops working from outside. Safe mode undoes it in 90 seconds if the panel stops answering." data-undo="1">Close</button></div></form>
<h3>Block an IP address</h3>
<form method="post" class="row"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<div><label for="ip">IP address</label><input type="text" id="ip" name="arg"></div>
<div><button class="btn danger" name="do" value="ip-block" data-confirm="Block this address? It can't reach anything on the server. If it's your own address, don't worry: the block undoes itself in 90 seconds unless you press Keep it." data-undo="1">Block</button><button class="btn" name="do" value="ip-unblock">Unblock</button></div></form>
<h3>Firewall rules</h3><pre class="log">{{ fw.get('out', '') }}</pre></div>
<div class="card"><h2>Recent panel sign-in attempts</h2>
<table><tr><th>When</th><th>Address</th><th>Username</th><th>Result</th></tr>
{% for a in attempts %}<tr><td class="num">{{ a.ts|when }}</td><td>{{ a.ip }}</td><td>{{ a.username }}</td>
<td>{% if a.ok %}<span class="pill ok">OK</span>{% else %}<span class="pill bad">Wrong</span>{% endif %}</td></tr>
{% else %}<tr><td colspan="4">None yet.</td></tr>{% endfor %}</table></div>
{% endblock %}"""

T["undo.html"] = """{% extends "base.html" %}{% block title %}Undo changes{% endblock %}{% block body %}
<h1>Undo changes</h1>
<p class="lead">Before the panel changes the web server, the firewall or the brute-force blocker, it saves how things were. Press a button to go back. Your sites' posts, members and files are never touched here (that's what Backups are for).</p>
{% if snaps %}<div class="card rivets"><h2>Undo the last change</h2>
<p><b>{{ snaps[0].reason }}</b> &middot; {{ snaps[0].time|when }} &middot; {{ snaps[0].what }}</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="name" value="{{ snaps[0].name }}">
<button class="btn main" data-busy="Putting it back..." data-confirm="Put the settings back to how they were {{ snaps[0].reason|lower }}? ({{ snaps[0].what }}). The web server reloads for a second. A new snapshot is made first, so you can undo this too." data-undo="1">{{ icon('undo') }}Undo last change</button></form></div>
<div class="card"><h2>Every saved point</h2>
<table><tr><th>When</th><th>Saved</th><th>What</th><th></th></tr>
{% for sn in snaps %}<tr><td class="num">{{ sn.time|when }}</td><td>{{ sn.reason }}</td><td>{{ sn.what }}</td>
<td><form class="inline" method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="name" value="{{ sn.name }}">
<button class="btn small" data-busy="Putting it back..." data-confirm="Go back to how things were {{ sn.reason|lower }} ({{ sn.time|when }})? This puts back: {{ sn.what }}. A new snapshot is made first." data-undo="1">Go back to this</button></form></td></tr>{% endfor %}</table>
<p class="hint">The newest 40 are kept.</p></div>
{% else %}<div class="card"><p>Nothing saved yet. The first snapshot is made the next time you change domains, the firewall or the blocker.</p></div>{% endif %}
{% endblock %}"""

T["updates.html"] = """{% extends "base.html" %}{% block title %}Updates{% endblock %}{% block body %}
<h1>Updates</h1><p class="lead">Keep Ubuntu patched. Security updates are the important ones.</p>
{% if reboot %}<div class="card rivets danger-zone"><h2>Restart needed</h2><p>Some updates finish only after a server restart. The forums come back by themselves in about 2 minutes.</p>
<form method="post" class="row"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<div><label for="cf">Type RESTART to confirm</label><input type="text" id="cf" name="confirm" autocomplete="off"></div>
<div><button class="btn danger" name="do" value="reboot">{{ icon('power') }}Restart server</button></div></form></div>{% endif %}
<div class="card rivets"><h2>Waiting: {{ count }}{% if security not in ('?', '0', 0) %} ({{ security }} security){% endif %}</h2>
<p class="hint">Last checked: {{ checked|when if checked else 'never' }}</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<button class="btn" name="do" value="check" data-busy="Checking (up to a minute)...">{{ icon('update') }}Check now</button>
<button class="btn main" name="do" value="security">Install security updates</button>
<button class="btn" name="do" value="all" data-confirm="Install every waiting update? Programs being updated restart for a moment. Some updates need a server restart afterwards." data-undo="0">Install all updates</button></form>
{% if listing %}<h3>What's waiting</h3><pre class="log">{{ listing }}</pre>{% endif %}</div>
<div class="card rivets"><h2>Automatic security updates</h2>
<p><span class="pill {{ 'ok' if auto else 'bad' }}">{{ 'On' if auto else 'Off' }}</span> &nbsp;Ubuntu installs security fixes by itself every day.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
{% if auto %}<button class="btn" name="do" value="auto-off">Turn off</button>{% else %}<button class="btn main" name="do" value="auto-on">Turn on (recommended)</button>{% endif %}</form></div>
{% endblock %}"""

T["job.html"] = """{% extends "base.html" %}{% block title %}{{ job.title }}{% endblock %}{% block body %}
<h1>{{ job.title }}</h1><p class="lead">You can watch it here. It's fine to leave this page; the work keeps going.</p>
<div class="card" data-job="{{ job.id }}"><p><span id="job-state" class="pill warn">Working...</span></p>
<pre class="log" id="job-out"></pre>
<p id="job-after" hidden><a class="btn main" href="/">Back to Home</a> <a class="btn" href="javascript:history.back()">Go back</a></p></div>
{% endblock %}"""

T["apps.html"] = """{% extends "base.html" %}{% block title %}Apps{% endblock %}{% block body %}
<h1>Apps</h1><p class="lead">Our own apps, ready to install with one button. Every app runs as its own locked-down user and keeps its data in SQLite, so there's no database server to look after.</p>
<div class="grid">
{% for a in cards %}<div class="card rivets app-card">
  <div class="app-head">{{ icon(a.icon or 'apps', 'ico big-ico') }}<div><h2>{{ a.name }}</h2>
  <p class="hint">Library version {{ a.version }}{% if a.by %} &middot; by {{ a.by }}{% endif %}</p></div></div>
  <p>{{ a.description }}</p>
  {% if a.installed %}
    <p><span class="pill {{ 'ok' if a.state == 'active' else 'bad' }}">{{ 'Running' if a.state == 'active' else 'Stopped' }}</span>
    &nbsp; Installed: <b>{{ a.iversion or 'yes' }}</b></p>
    {% if a.domains %}<p><a class="btn small" href="https://{{ a.domains[0] }}" target="_blank" rel="noopener">Open {{ a.domains[0] }}</a></p>
    {% else %}<p class="hint">No web address yet. Add one on <a href="/domains">Domains &amp; HTTPS</a>.</p>{% endif %}
    {% if a.first_run_note %}<p class="hint">{{ a.first_run_note }}</p>{% endif %}
    <form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="app" value="{{ a.id }}">
    <button class="btn main" name="do" value="restart" data-busy="Restarting...">Restart</button>
    {% if a.state == 'active' %}<button class="btn danger" name="do" value="stop" data-confirm="Stop {{ a.name }}? Visitors will see an error until you start it again.">Stop</button>
    {% else %}<button class="btn" name="do" value="start">Start</button>{% endif %}
    {% if a.iversion != a.version and not a.iversion.startswith('uploaded') %}<button class="btn" name="do" value="reinstall" data-confirm="Update {{ a.name }} to version {{ a.version }}? A backup is made first.">Update to {{ a.version }}</button>{% endif %}
    </form>
    <details><summary>More: update from a ZIP, or remove</summary>
    <form method="post" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="app" value="{{ a.id }}">
    <label>Update from a ZIP file</label><input type="file" name="zip" accept=".zip" required><br>
    <button class="btn" name="do" value="upload" data-busy="Uploading...">Update from ZIP</button></form>
    <form method="post" class="row"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="app" value="{{ a.id }}">
    <div><label>Type {{ a.name }} to remove it</label><input type="text" name="confirm" autocomplete="off"></div>
    <div><button class="btn danger" name="do" value="uninstall">Remove</button></div></form>
    <p class="hint">Removing deletes nothing: a backup is made and the files are set aside.</p>
    <form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="app" value="{{ a.id }}">
    <button class="btn small" name="do" value="reinstall" data-confirm="Put the library version {{ a.version }} of {{ a.name }} back? A backup is made first and your data stays.">Reinstall library version {{ a.version }}</button></form></details>
  {% else %}
    <p><span class="pill warn">Not installed</span></p>
    <form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="app" value="{{ a.id }}">
    <button class="btn main" name="do" value="install">{{ icon('update') }}Install {{ a.name }}</button></form>
  {% endif %}
</div>{% else %}<div class="card"><p>No apps in the library yet.</p></div>{% endfor %}
</div>
<div class="card"><h2>More apps coming</h2><p>New apps from Tony Ford show up here after a panel update. Each one is checked before it's added.</p></div>
{% endblock %}"""

T["files.html"] = """{% extends "base.html" %}{% block title %}Files{% endblock %}{% block body %}
<h1>Files</h1><p class="lead">Files of your apps ({{ root }}). Deleted things go to the <a href="/files/trash">Trash</a> first.</p>
{% if apps|length > 1 %}<div class="tabs">{% for a in apps %}<a class="{{ 'on' if a.id == app }}" href="/files?app={{ a.id }}">{{ a.name }}</a>{% endfor %}</div>{% endif %}
<p class="crumbs"><a href="/files?app={{ app }}">Top folder</a>{% for name, path in crumbs %} / <a href="/files?app={{ app }}&path={{ path|urlencode }}">{{ name }}</a>{% endfor %}</p>
{% if rel == data_dir or rel.startswith(data_dir ~ '/') %}<div class="flash info">Careful: this is the forums' live data (database, uploads). Make a backup before changing things here.</div>{% endif %}
<div class="card"><table>
<tr><th>Name</th><th>Size</th><th>Changed</th><th></th></tr>
{% if parent is not none %}<tr><td colspan="4"><a class="fname" href="/files?app={{ app }}&path={{ parent|urlencode }}">{{ icon('files') }}.. (up one folder)</a></td></tr>{% endif %}
{% for e in entries %}<tr>
<td><a class="fname" href="{{ '/files' if e.dir else '/files/edit' }}?app={{ app }}&path={{ e.rel|urlencode }}">{{ icon('files' if e.dir else 'logs') }}{{ e.name }}</a></td>
<td class="num">{{ '' if e.dir else e.size|human }}</td><td class="num">{{ e.mtime|when }}</td>
<td class="nowrap">{% if not e.dir %}<a class="btn small" href="/files/download?app={{ app }}&path={{ e.rel|urlencode }}">Download</a>{% endif %}
{% if not e.protected %}<form class="inline" method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<input type="hidden" name="path" value="{{ rel }}"><input type="hidden" name="app" value="{{ app }}"><input type="hidden" name="target" value="{{ e.rel }}">
<button class="btn small danger" name="do" value="delete" data-confirm="Move {{ e.name }} to the trash?">Delete</button></form>{% endif %}</td></tr>
{% else %}<tr><td colspan="4">This folder is empty.</td></tr>{% endfor %}</table></div>
<div class="grid">
<div class="card rivets"><h2>Upload files here</h2><form method="post" enctype="multipart/form-data">
<input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="path" value="{{ rel }}"><input type="hidden" name="app" value="{{ app }}">
<div class="drop" data-drop><b>Drag files here</b> or pick them:<input type="file" name="files" multiple required></div><button class="btn main" name="do" value="upload" data-busy="Uploading...">Upload</button></form></div>
<div class="card rivets"><h2>New folder</h2><form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<input type="hidden" name="path" value="{{ rel }}"><input type="hidden" name="app" value="{{ app }}"><label for="nf">Folder name</label><input type="text" id="nf" name="name" required>
<br><button class="btn" name="do" value="mkdir">Make folder</button></form></div>
<div class="card rivets"><h2>Rename</h2><form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<input type="hidden" name="path" value="{{ rel }}"><input type="hidden" name="app" value="{{ app }}"><label for="rt">Which one</label>
<select id="rt" name="target">{% for e in entries if not e.protected %}<option value="{{ e.rel }}">{{ e.name }}</option>{% endfor %}</select>
<label for="rn">New name</label><input type="text" id="rn" name="name" required><br><button class="btn" name="do" value="rename">Rename</button></form></div>
</div>{% endblock %}"""

T["edit.html"] = """{% extends "base.html" %}{% block title %}{{ rel }}{% endblock %}{% block body %}
<h1 class="breakall">{{ rel }}</h1>
<p class="lead"><a href="/files?app={{ app }}&path={{ parent|urlencode }}">Back to the folder</a> &middot; {{ size|human }} &middot; <a href="/files/download?app={{ app }}&path={{ rel|urlencode }}">Download</a></p>
{% if content is not none %}<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="path" value="{{ rel }}"><input type="hidden" name="app" value="{{ app }}">
<textarea class="editor" name="content" spellcheck="false">{{ content }}</textarea>
<p><button class="btn main" type="submit" data-busy="Saving...">Save</button></p></form>
{% else %}<div class="card"><p>This file can't be edited here (it's a picture, a database, or very large). You can download it.</p></div>{% endif %}
{% endblock %}"""

T["trash.html"] = """{% extends "base.html" %}{% block title %}Trash{% endblock %}{% block body %}
<h1>Trash</h1><p class="lead">Things you deleted in Files. Put them back, or empty the trash to free space.</p>
<div class="card"><table><tr><th>What</th><th>Deleted</th><th>Size</th><th></th></tr>
{% for t in items %}<tr><td class="fname">{{ t.app }}: {{ t.rel }}{% if t.dir %} (folder){% endif %}</td><td class="num">{{ t.when }}</td>
<td class="num">{{ '' if t.dir else t.size|human }}</td>
<td><form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="name" value="{{ t.name }}">
<button class="btn small" name="do" value="restore">Put back</button></form></td></tr>
{% else %}<tr><td colspan="4">The trash is empty.</td></tr>{% endfor %}</table></div>
{% if items %}<div class="card danger-zone"><h2>Empty the trash</h2><p>This deletes everything above forever.</p>
<form method="post" class="row"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<div><label for="cf">Type EMPTY to confirm</label><input type="text" id="cf" name="confirm" autocomplete="off"></div>
<div><button class="btn danger" name="do" value="empty">Empty trash</button></div></form></div>{% endif %}
{% endblock %}"""

T["backups.html"] = """{% extends "base.html" %}{% block title %}Backups{% endblock %}{% block body %}
<h1>Backups</h1><p class="lead">A backup holds everything people made in an app: posts, members, photos, settings and uploads. Every installed app is backed up every night at 4:00 AM by itself.</p>
<div class="card rivets"><form method="post" class="row"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
{% if apps|length > 1 %}<div><label for="bapp">Which app</label><select id="bapp" name="app">{% for a in apps %}<option value="{{ a.id }}">{{ a.name }}</option>{% endfor %}</select></div>
{% else %}<input type="hidden" name="app" value="pythonforums">{% endif %}
<div><button class="btn main" name="do" value="now" data-busy="Backing up...">{{ icon('backup') }}Back up now</button></div></form>
<table><tr><th>Backup</th><th>App</th><th>Size</th><th>Made</th><th></th></tr>
{% for b in items %}<tr><td class="fname">{{ b.name }}</td><td>{{ b.app }}</td><td class="num">{{ b.size|human }}</td><td class="num">{{ b.mtime|when }}</td>
<td class="nowrap"><a class="btn small" href="/backups/download/{{ b.name }}">Download</a>
{% if r2.account %}<form class="inline" method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="name" value="{{ b.name }}">
<button class="btn small" name="do" value="r2" data-busy="Uploading...">To R2</button></form>{% endif %}
<form class="inline" method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="name" value="{{ b.name }}">
<button class="btn small danger" name="do" value="delete" data-confirm="Delete this backup forever?" data-undo="0">Delete</button></form></td></tr>
{% else %}<tr><td colspan="5">No backups yet. Press "Back up now".</td></tr>{% endfor %}</table></div>
<div class="card rivets danger-zone"><h2>Put a backup back (restore)</h2>
<p>This replaces that app's data with the backup you pick. A safety backup of what's there now is made first.</p>
<form method="post" class="row"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<div><label for="rb">Backup</label><select id="rb" name="name">{% for b in items %}<option>{{ b.name }}</option>{% endfor %}</select></div>
<div><label for="rc">Type RESTORE to confirm</label><input type="text" id="rc" name="confirm" autocomplete="off"></div>
<div><button class="btn danger" name="do" value="restore" data-busy="Restoring...">Restore</button></div></form>
<h3>Add a backup file from your computer</h3>
<form method="post" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<input type="file" name="file" accept=".gz,.tgz" required> <button class="btn" name="do" value="upload">Add file</button></form></div>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<div class="card rivets"><h2>Settings</h2>
<label for="keep">Keep this many backups of each app on the server</label><input type="number" id="keep" name="keep" min="1" max="90" value="{{ keep }}">
<h3>Cloudflare R2 (off-site copy)</h3>
<p>{% if r2.account %}Using <b>{{ r2_used|human }}</b> of your <b>{{ r2.cap_gb }} GB</b> limit. Operations this month: {{ r2_ops }} of 900,000 allowed.{% else %}Not set up yet.{% endif %}</p>
{% if r2_last %}<p class="hint">Last R2 result: {{ r2_last }}</p>{% endif %}
<p class="hint"><b>Hard limit:</b> the panel never uploads if the whole bucket would go over {{ r2.cap_gb }} GB (the free tier is 10 GB), and pauses before the monthly free operations run out. R2 bills past the free tier, so this keeps it at $0.</p>
<label class="check"><input type="checkbox" name="r2_auto" value="1" {% if r2.auto %}checked{% endif %}> Copy each nightly backup to R2</label>
<div class="row"><div><label for="ra">Account ID</label><input type="text" id="ra" name="r2_account" value="{{ r2.account }}"></div>
<div><label for="rbk">Bucket name</label><input type="text" id="rbk" name="r2_bucket" value="{{ r2.bucket }}"></div></div>
<div class="row"><div><label for="rk">Access Key ID</label><input type="text" id="rk" name="r2_key" value="{{ r2.key }}" autocomplete="off"></div>
<div><label for="rs">Secret Access Key</label><input type="password" id="rs" name="r2_secret" autocomplete="new-password" placeholder="{{ 'saved (leave empty to keep)' if has_secret else '' }}"></div></div>
<div class="row"><div><label for="rkeep">Keep this many backups in R2</label><input type="number" id="rkeep" name="r2_keep" min="1" max="60" value="{{ r2.keep }}"></div>
<div><label for="cap">Safety limit in GB (most 9.5)</label><input type="number" id="cap" name="r2_cap_gb" min="0.5" max="9.5" step="0.5" value="{{ r2.cap_gb }}"></div></div>
<p><button class="btn main" name="do" value="settings">Save settings</button>
<button class="btn" name="do" value="r2-test" data-busy="Testing...">Test R2</button></p></div></form>
{% endblock %}"""

T["logs.html"] = """{% extends "base.html" %}{% block title %}Logs{% endblock %}{% block body %}
<h1>Logs</h1><p class="lead">What the server has been doing. Newest is at the bottom (Panel activity: newest on top).</p>
<div class="tabs">{% for key, label in sources %}<a class="{{ 'on' if key == src }}" href="/logs?src={{ key }}&n={{ n }}">{{ label }}</a>{% endfor %}</div>
<p class="tabs">{% for k in [100, 200, 500, 1000] %}<a class="{{ 'on' if n == k }}" href="/logs?src={{ src }}&n={{ k }}">{{ k }} lines</a>{% endfor %}
<a href="/logs?src={{ src }}&n={{ n }}">Refresh</a></p>
<pre class="log">{{ text }}</pre>{% endblock %}"""

T["account.html"] = """{% extends "base.html" %}{% block title %}My Account{% endblock %}{% block body %}
<h1>My Account</h1><p class="lead">Signed in as <b>{{ user.username }}</b>.</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<div class="card rivets"><h2>Change password</h2>
<label for="c1">Current password</label><input type="password" id="c1" name="current" autocomplete="current-password">
<label for="c2">New password (12+ characters)</label><input type="password" id="c2" name="new" autocomplete="new-password">
<label for="c3">New password again</label><input type="password" id="c3" name="new2" autocomplete="new-password">
<label for="c4">6-digit phone code</label><input class="code" type="text" id="c4" name="code" inputmode="numeric" maxlength="7">
<p><button class="btn main" name="do" value="password">Change password</button></p></div></form>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<div class="card rivets"><h2>Recovery codes</h2><p>You have <b>{{ left }}</b> unused recovery code{{ '' if left == 1 else 's' }}.</p>
<label for="c5">6-digit phone code</label><input class="code" type="text" id="c5" name="code" inputmode="numeric" maxlength="7">
<p><button class="btn" name="do" value="recovery">Make new recovery codes</button></p></div></form>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}">
<div class="card rivets"><h2>Sign me out after</h2>
<select name="minutes">{% for m in [15, 30, 60, 120, 240] %}<option value="{{ m }}" {% if minutes|int == m %}selected{% endif %}>{{ m }} minutes of no use</option>{% endfor %}</select>
<p><button class="btn" name="do" value="timeout">Save</button></p></div></form>
<div class="card"><h2>Locked out?</h2><p>Over SSH run <code>sudo tfpanel reset-password {{ user.username }}</code>
(or <code>reset-2fa</code> if you lost your phone and your recovery codes).</p></div>
{% endblock %}"""

T["storage.html"] = """{% extends "base.html" %}{% block title %}R2 Storage{% endblock %}{% block body %}
<h1>R2 Storage</h1><p class="lead">Your Cloudflare R2 bucket: music, apps, anything. Uploads stop before your {{ '%.1f'|format(conf.cap_gb) }} GB safety limit, so it stays free.</p>
{% if not ready %}<div class="card"><p>R2 isn't set up yet. Add your R2 keys on the <a href="/backups">Backups</a> page first.</p></div>
{% else %}
{% if error %}<div class="flash error">{{ error }}</div>{% endif %}
<div class="card"><div class="svc"><span>Bucket <b>{{ conf.bucket }}</b></span><b>{{ used|human }} of {{ '%.1f'|format(conf.cap_gb) }} GB</b></div>
<div class="bar{{ ' hot' if used >= cap * 0.9 }}"><i style="width:{{ [100, (used * 100 / cap)|round(1)]|min }}%"></i></div></div>
<p class="crumbs"><a href="/storage">Top folder</a>{% for name, path in crumbs %} / <a href="/storage?prefix={{ path|urlencode }}">{{ name }}</a>{% endfor %}</p>
<div class="card"><table>
<tr><th>Name</th><th>Size</th><th>Changed</th><th></th></tr>
{% if parent is not none %}<tr><td colspan="4"><a class="fname" href="/storage?prefix={{ parent|urlencode }}">{{ icon('files') }}.. (up one folder)</a></td></tr>{% endif %}
{% for d in folders %}<tr><td><a class="fname" href="/storage?prefix={{ d.key|urlencode }}">{{ icon('files') }}{{ d.name }}</a></td>
<td class="num">{{ d.size|human }}</td><td class="num">{{ d.count }} file{{ '' if d.count == 1 else 's' }}</td>
<td class="nowrap"><form class="inline" method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="prefix" value="{{ prefix }}"><input type="hidden" name="key" value="{{ d.key }}">
<button class="btn small danger" name="do" value="delete" data-confirm="Delete the folder {{ d.name }} and EVERYTHING in it from R2? This can't be undone.">Delete</button></form></td></tr>{% endfor %}
{% for f in files %}<tr><td><span class="fname">{{ icon('logs') }}{{ f.name }}</span></td><td class="num">{{ f.size|human }}</td><td class="num">{{ f.modified[:10] }}</td>
<td class="nowrap"><form class="inline" method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="prefix" value="{{ prefix }}"><input type="hidden" name="key" value="{{ f.key }}">
<button class="btn small danger" name="do" value="delete" data-confirm="Delete {{ f.name }} from R2? This can't be undone.">Delete</button></form></td></tr>{% endfor %}
{% if not folders and not files %}<tr><td colspan="4">This folder is empty.</td></tr>{% endif %}</table></div>
<div class="grid">
<div class="card rivets"><h2>Upload here</h2><form method="post" enctype="multipart/form-data"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="prefix" value="{{ prefix }}">
<div class="drop" data-drop><b>Drag files here</b> or pick them:<input type="file" name="files" multiple required></div><button class="btn main" name="do" value="upload" data-busy="Uploading...">Upload to R2</button></form></div>
<div class="card rivets"><h2>New folder</h2><form method="post"><input type="hidden" name="csrf" value="{{ csrf_token() }}"><input type="hidden" name="prefix" value="{{ prefix }}">
<label for="nf">Folder name (like music or apps)</label><input type="text" id="nf" name="name" required><br><button class="btn" name="do" value="mkdir">Make folder</button></form></div>
</div>{% endif %}{% endblock %}"""

T["about.html"] = """{% extends "base.html" %}{% block title %}About{% endblock %}{% block body %}
<h1>About</h1>
<div class="card rivets"><img src="/about.png" alt="Tony Ford" style="float:right;width:160px;max-width:35%;border-radius:12px;margin:0 0 10px 16px">
<h2>Tony Ford's Server Panel {{ VERSION }}</h2>
<p>A simple, free control panel for dedicated servers and VPS.</p>
<p>Created by <b>Anthony W. Ford, Jr. (Tony Ford) &amp; AI Team</b></p>
<p><a class="btn" href="https://tonyford.us" target="_blank" rel="noopener">TonyFord.us</a>
<a class="btn" href="https://github.com/AWFordJr/Tony-Fords-Server-Panel/releases" target="_blank" rel="noopener">Downloads and updates</a></p></div>
<div class="card"><h2>License</h2>
<p>Freeware. Free to use and free to share unmodified. No reselling. Copyright (c) 2026 Anthony W. Ford, Jr. (Tony Ford) &amp; AI Team (TonyFord.us). All rights reserved. The full text is in LICENSE.txt.</p></div>
<div style="clear:both"></div>
{% endblock %}"""

T["error.html"] = """{% extends "base.html" %}{% block title %}{{ code }}{% endblock %}
{% block body %}<div class="card"><h1>{{ msg }}</h1><p><a class="btn" href="/">Go to Home</a></p></div>{% endblock %}
{% block auth %}<div class="card"><h1>{{ msg }}</h1><p><a class="btn" href="/login">Go to sign in</a></p></div>{% endblock %}"""

app.jinja_loader = DictLoader(T)
app.jinja_env.autoescape = True

if __name__ == "__main__":
    cli()
