"""Builds the web version of the guides (tonyford.us/server-panel) from docs/*.md.
By Anthony W. Ford, Jr. (Tony Ford) & AI Team. Free to use, not open source. See LICENSE.txt.
Usage:  pip install markdown   then   python tools/build-guides-site.py docs OUTPUT_FOLDER
"""
import markdown, re, os, shutil, sys
SRC, OUT = sys.argv[1], sys.argv[2]
shutil.rmtree(OUT, ignore_errors=True); os.makedirs(OUT + "/screenshots")
for f in os.listdir(SRC + "/screenshots"): shutil.copy(SRC + "/screenshots/" + f, OUT + "/screenshots/")
for f in ("preview-firewall-safe-mode.png", "preview-before-you-do-this.png"): shutil.copy(SRC + "/" + f, OUT + "/" + f)
pages = ["README", "1-INSTALL", "2-FIRST-SIGN-IN", "3-PAGE-BY-PAGE", "4-DOMAINS-AND-HTTPS", "5-BACKUPS-AND-R2",
         "6-SECURITY-AND-UNDO", "7-TROUBLESHOOTING", "8-FOR-HOSTING-COMPANIES"]
names = {"README": "All guides", "1-INSTALL": "1. Install", "2-FIRST-SIGN-IN": "2. First sign-in",
         "3-PAGE-BY-PAGE": "3. Every page", "4-DOMAINS-AND-HTTPS": "4. Domains & HTTPS",
         "5-BACKUPS-AND-R2": "5. Backups & R2", "6-SECURITY-AND-UNDO": "6. Security & Undo",
         "7-TROUBLESHOOTING": "7. Fixing problems", "8-FOR-HOSTING-COMPANIES": "8. For hosts"}
CSS = """:root{--bg:#ece7e1;--card:#faf8f5;--ink:#1f1b16;--muted:#5b5249;--accent:#9a5a00;--line:#d8d0c6;--code:#1b1815}
@media (prefers-color-scheme:dark){:root{--bg:#1c1a17;--card:#262320;--ink:#f1ece5;--muted:#bdb3a7;--accent:#f0a83a;--line:#3a3530;--code:#0f0d0b}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:18px/1.65 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
header{background:#2b2723;color:#f6efe6;padding:16px 24px;display:flex;gap:14px;align-items:center;flex-wrap:wrap}
header b{font-size:22px}header span{opacity:.8;font-size:15px}
nav{background:var(--card);border-bottom:1px solid var(--line);padding:10px 24px;display:flex;flex-wrap:wrap;gap:6px}
nav a{padding:6px 12px;border:1px solid var(--line);border-radius:10px;text-decoration:none;color:var(--ink);font-size:15px}
nav a.on{border-color:var(--accent);color:var(--accent);font-weight:600}
main{max-width:980px;margin:24px auto;padding:28px 32px;background:var(--card);border:1px solid var(--line);border-radius:16px}
a{color:var(--accent)}img{max-width:100%;height:auto;border:1px solid var(--line);border-radius:10px}
pre{background:var(--code);color:#f3efe9;padding:14px 16px;border-radius:10px;overflow:auto;font-size:15px}
code{font-family:ui-monospace,Consolas,monospace;font-size:.92em}p code,li code,td code{background:rgba(127,127,127,.15);padding:1px 5px;border-radius:5px}
table{border-collapse:collapse;width:100%;margin:12px 0;font-size:16px}th,td{border-bottom:1px solid var(--line);padding:8px 10px;text-align:left;vertical-align:top}
blockquote{margin:12px 0;padding:8px 16px;border-left:4px solid var(--accent);background:rgba(240,168,58,.08);border-radius:6px}
h1{font-size:32px;line-height:1.2}h2{margin-top:36px;border-top:1px solid var(--line);padding-top:20px}
footer{text-align:center;color:var(--muted);font-size:15px;padding:10px 0 40px}"""
def fix_links(html):
    html = html.replace('href="PANEL-GUIDE.md"', 'href="https://github.com/AWFordJr/Tony-Fords-Server-Panel/blob/main/docs/PANEL-GUIDE.md"')
    html = re.sub(r'href="([0-9A-Z][\w-]*)\.md(#[^"]*)?"', lambda m: 'href="%s.html%s"' % ("index" if m.group(1) == "README" else m.group(1), m.group(2) or ""), html)
    html = html.replace('href="README.md"', 'href="index.html"').replace('href="PANEL-GUIDE.md"', 'href="https://github.com/AWFordJr/Tony-Fords-Server-Panel/blob/main/docs/PANEL-GUIDE.md"')
    html = re.sub(r'href="\.\./([^"]+)"', r'href="https://github.com/AWFordJr/Tony-Fords-Server-Panel/blob/main/\1"', html)
    html = re.sub(r'<a href="(https?://(?!tonyford\.us)[^"]+)"', r'<a href="\1" target="_blank" rel="noopener"', html)
    return html
for p in pages:
    md = open(f"{SRC}/{p}.md", encoding="utf-8").read()
    body = markdown.markdown(md, extensions=["tables", "fenced_code", "toc", "md_in_html"])
    body = fix_links(body)
    nav = "".join('<a href="%s.html"%s>%s</a>' % ("index" if q == "README" else q, ' class="on"' if q == p else "", names[q]) for q in pages)
    title = re.search(r"^# (.+)$", md, re.M).group(1)
    html = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title} · Tony Ford's Server Panel</title><style>{CSS}</style></head><body>
<header><b>Tony Ford's Server Panel</b><span>Guides · free, simple control panel for your own server</span></header>
<nav>{nav}</nav><main>{body}</main>
<footer>Tony Ford's Server Panel 1.3.0 · By Anthony W. Ford, Jr. (Tony Ford) &amp; AI Team · Freeware: no ads, no paid tiers, nothing to buy</footer></body></html>"""
    open(f"{OUT}/{'index' if p == 'README' else p}.html", "w", encoding="utf-8", newline="\n").write(html)
print("built", len(pages))
