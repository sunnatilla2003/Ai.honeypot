"""
core/web_honeypot.py — FastAPI asosidagi "Alvora Universiteti" moliya portali (tuzoq veb-sensor).

  WebPortal   — tarmoqdan mustaqil mantiq (benchmark, FastAPI va Streamlit portali shuni ishlatadi)
  create_app  — FastAPI ilovasi (jonli rejim)

AI-Hybrid portal moslashuvchan aldaydi: SQL xatosini "ko'rsatadi", SQLi bilan login'ni
"o'tkazib yuboradi", ichki kabinetda zaxira nusxalar, talabalar to'lovlari va IT eslatmalarini
taklif qiladi — hujumchi chuqurroq kirsin va har bir qadami MITRE ATT&CK bo'yicha yozib olinsin.
Traditional portal — oddiy statik login sahifasi.
"""
import csv
import html
import io
import re
import time
import urllib.parse
import uuid

from fastapi import FastAPI, Request
from fastapi.responses import Response

import config
from analytics.mitre_mapper import Detection, HybridClassifier
from core.ai_deception import UNAME_A, VirtualFileSystem

COOKIE = "NXSESSID"
MAX_BODY_BYTES = 64 * 1024        # internetdagi skanerlar katta tanali so'rov bilan xotirani to'ldirmasin
PRUNE_EVERY = 500                 # har 500 ta yangi sessiyada eskirganlarini xotiradan tozalaymiz

VIP_FILE = "student_payments_cards_2026.csv"
IT_NOTES_FILE = "it_admin_secret_notes.txt"
INTERNAL_ROUTES = ("/portal", "/backup", "/clients", "/it-notes")

_CSS = """body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f4f6f9;color:#1d2433}
header{background:#0d3b66;color:#fff;padding:14px 28px;display:flex;gap:22px;align-items:center}
header a{color:#cfe3ff;text-decoration:none}main{max-width:900px;margin:28px auto;padding:0 16px}
.card{background:#fff;border:1px solid #dde3ec;border-radius:8px;padding:22px;margin-bottom:16px}
input{display:block;width:280px;margin:8px 0;padding:8px}button{padding:8px 18px}
table{width:100%;border-collapse:collapse}td,th{border-bottom:1px solid #e3e7ee;padding:8px;text-align:left}
pre{background:#f7f9fc;border:1px solid #e3e7ee;padding:14px;white-space:pre-wrap}
.err{color:#b42318}.muted{color:#667085;font-size:13px}"""


def _page(title, body):
    return (f"<!doctype html><html><head><meta charset='utf-8'><title>{html.escape(title)} — "
            f"{config.COMPANY_NAME}</title><style>{_CSS}</style></head><body><header>"
            f"<b>{config.COMPANY_NAME}</b><a href='/'>Home</a><a href='/track'>Contracts</a>"
            f"<a href='/search'>Search</a><a href='/login'>Staff portal</a></header>"
            f"<main>{body}</main></body></html>")


_LOGIN = ("<div class='card'><h2>Staff portal</h2>{msg}<form method='POST' action='/login'>"
          "<input name='username' placeholder='Username'><input name='password' type='password' "
          "placeholder='Password'><button>Sign in</button></form>"
          "<p class='muted'>Authorized personnel only. Activity is monitored.</p></div>")

_SQL_ERROR = ("<div class='card err'><b>Database error</b><br>SQLSTATE[42000]: Syntax error or access "
              "violation: 1064 You have an error in your SQL syntax; check the manual that corresponds "
              "to your MySQL server version for the right syntax to use near '{frag}' at line 1</div>")


def sql_error_text(fragment):
    """MySQL xato matni (Streamlit portali ham aynan shu matnni ko'rsatadi)."""
    return ("SQLSTATE[42000]: Syntax error or access violation: 1064 You have an error in your SQL "
            "syntax; check the manual that corresponds to your MySQL server version for the right "
            f"syntax to use near '{fragment[-30:]}' at line 1")


def vip_clients_rows():
    """Talabalar to'lovlari jadvali (canary CSV faylidan o'qiladi)."""
    return list(csv.DictReader(io.StringIO(config.CANARY_FILES[VIP_FILE]["content"])))


class WebPortal:
    def __init__(self, engine):
        self.engine = engine
        self.hybrid = engine.is_hybrid
        self.sessions = {}            # sid -> HoneypotSession
        self.fs = VirtualFileSystem()
        self.normalize = HybridClassifier.normalize
        self._created = 0

    # ------------------------------------------------------------------ sessiya
    def get_session(self, sid, ip, ua):
        now = self.engine.clock.now()
        s = self.sessions.get(sid) if sid else None
        if s is None or s.src_ip != ip or now - s.extra.get("last", now) > config.WEB_SESSION_IDLE_SEC:
            sid = uuid.uuid4().hex
            s = self.engine.open_session("web", ip, ua[:200])
            self.sessions[sid] = s
            self._created += 1
            if self._created % PRUNE_EVERY == 0:
                self._prune(now)
        s.extra["last"] = now
        return s, sid

    def _prune(self, now):
        """Cookie yubormaydigan botlar har so'rovda yangi sessiya ochadi — eskirganlarini o'chiramiz.

        Eskirgan sessiya baribir qayta ishlatilmaydi (get_session yangisini ochadi), shuning uchun
        bu natijalarga ta'sir qilmaydi; faqat xotira cheksiz o'smaydi. Bazadagi yozuvlar saqlanadi.
        """
        stale = [k for k, v in self.sessions.items()
                 if now - v.extra.get("last", now) > config.WEB_SESSION_IDLE_SEC]
        for k in stale:
            del self.sessions[k]

    # ------------------------------------------------------------------ asosiy
    def handle(self, s, method, path, query, form, raw_body, headers, t0=None):
        """query/form: {kalit: qiymat}. Qaytaradi: (status, content_type, body, extra_headers)."""
        t0 = t0 or time.perf_counter()
        raw_url = path + (("?" + urllib.parse.urlencode(query)) if query else "")
        resp = self.engine.responder
        if resp is not None and resp.is_trap_blocked(s.src_ip):       # canary'dan keyin eshik yopiq
            self.engine._log(s, "blocked", f"{method} {raw_url}"[:500], None, "403 blocked")
            return 403, "text/html", _page("Access denied", (
                "<div class='card'><h2>403 — Access denied</h2><p>Your IP address has been blocked by the "
                "security policy.</p></div>")), {}
        values = list(query.values()) + list(form.values()) + ([raw_body] if raw_body and not form else [])
        dets = self.engine.analyze_web(s, method, path, raw_url, values, headers, t0=t0)
        kinds = {d.attack_type for d in dets}
        route = path.rstrip("/") or "/"
        if self.hybrid:
            return self._hybrid_route(s, method, route, query, form, kinds)
        return self._traditional_route(s, method, route, form)

    # ------------------------------------------------------------------ Traditional
    def _traditional_route(self, s, method, route, form):
        if route == "/health":
            return 200, "text/plain", "OK", {}
        if route == "/":
            return 200, "text/html", "<html><body><h1>Welcome</h1><a href='/login'>Login</a></body></html>", {}
        if route == "/login":
            msg = ""
            if method == "POST":
                self.engine.authenticate(s, form.get("username", ""), form.get("password", ""))
                msg = "<p>Invalid credentials</p>"
            return 200, "text/html", ("<html><body><form method='POST'><input name='username'>"
                                      f"<input name='password' type='password'><button>Login</button></form>{msg}"
                                      "</body></html>"), {}
        return 404, "text/html", "<html><body><h1>Not Found</h1></body></html>", {}

    # ------------------------------------------------------------------ AI-Hybrid
    def _auth_bypass(self, s, user):
        """SQLi bilan parolsiz kirish — MITRE T1078 (Valid Accounts) sifatida qayd etiladi."""
        self.engine._log(s, "auth", f"web login bypass via SQL injection: user={user[:80]}",
                         Detection("T1078", "auth_bypass", "critical", "SQL injection authentication bypass"),
                         "access granted")
        self.engine.touch_session(s)

    def _hybrid_route(self, s, method, route, query, form, kinds):
        if route == "/health":
            return 200, "text/plain", "OK", {}
        if route in ("/", "/index.html"):
            return 200, "text/html", _page("Home", (
                "<div class='card'><h1>Tuition payments — fast and transparent</h1><p>Alvora University "
                "Finance &amp; Accounting Office. Check your contract status with your student ID or "
                "contact the accounting office, building 2, room 104.</p></div>")), {}
        if route == "/robots.txt":
            return 200, "text/plain", "User-agent: *\nDisallow: /portal\nDisallow: /backup\n", {}
        if route == "/login":
            if method != "POST":
                return 200, "text/html", _page("Login", _LOGIN.format(msg="")), {}
            user, pwd = form.get("username", ""), form.get("password", "")
            ok = self.engine.authenticate(s, user, pwd)
            if not ok and "sqli" in kinds:
                ok = True              # SQLi bilan "kirish"ga ruxsat — hujumchini chuqurroq jalb qilish
                self._auth_bypass(s, user)
            if ok:
                s.auth_success = True
                s.extra["user"] = user.split("'")[0] or "admin"
                return 302, "text/html", "", {"Location": "/portal"}
            return 200, "text/html", _page("Login", _LOGIN.format(
                msg="<p class='err'>Invalid username or password.</p>")), {}
        if route == "/portal":
            if not s.auth_success:
                return 302, "text/html", "", {"Location": "/login"}
            return 200, "text/html", _page("Portal", (
                "<div class='card'><h2>Operations portal</h2><ul><li><a href='/backup'>Backup manager</a>"
                "</li><li><a href='/clients'>Student payments &amp; contracts</a></li>"
                "<li><a href='/it-notes'>IT department notes</a></li>"
                "<li><a href='/track'>Contract status</a></li><li><a href='/api/ping?host=10.20.0.15'>"
                "Network diagnostics</a></li></ul></div>")), {}
        if route == "/backup":
            if not s.auth_success:
                return 302, "text/html", "", {"Location": "/login"}
            rows = "".join(
                f"<tr><td><a href='/backup/download?file={urllib.parse.quote(n)}'>{html.escape(n)}</a></td>"
                f"<td>{len(self.fs.nodes['/srv/backup/' + n]['c']) * 911} B</td><td>2026-11-20 02:30</td></tr>"
                for n in self.fs.children("/srv/backup"))
            return 200, "text/html", _page("Backups", (
                "<div class='card'><h2>Backup manager</h2><table><tr><th>File</th><th>Size</th>"
                f"<th>Created</th></tr>{rows}</table></div>")), {}
        if route == "/backup/download":
            name = query.get("file", "")
            clean = self.normalize(name)
            if "lfi" in kinds and "passwd" in clean:
                return 200, "text/plain", self.fs.nodes["/etc/passwd"]["c"], {}
            base = clean.split("/")[-1]
            if base in config.CANARY_FILES:
                self.engine.record_canary(s, base, "download", f"GET /backup/download?file={name}")
                return 200, "application/octet-stream", config.CANARY_FILES[base]["content"], {
                    "Content-Disposition": f"attachment; filename={base}"}
            if f"/srv/backup/{base}" in self.fs.nodes:
                return 200, "application/octet-stream", self.fs.nodes[f"/srv/backup/{base}"]["c"], {}
            return 404, "text/html", _page("Not found", "<div class='card'>File not found.</div>"), {}
        if route == "/clients":
            if not s.auth_success:
                return 302, "text/html", "", {"Location": "/login"}
            rows = "".join(
                f"<tr><td>{html.escape(r['student_id'])}</td><td>{html.escape(r['full_name'])}</td>"
                f"<td>{html.escape(r['contract_no'])}</td><td>{int(r['contract_uzs']):,} UZS</td>"
                f"<td>{html.escape(r['payment_card'])}</td></tr>" for r in vip_clients_rows())
            return 200, "text/html", _page("Student payments", (
                "<div class='card'><h2>Student payments &amp; contracts</h2><table><tr><th>ID</th><th>Student</th>"
                f"<th>Contract</th><th>Amount</th><th>Card</th></tr>{rows}</table>"
                "<p><a href='/clients/export'>Export (CSV)</a></p></div>")), {}
        if route == "/clients/export":
            if not s.auth_success:
                return 302, "text/html", "", {"Location": "/login"}
            self.engine.record_canary(s, VIP_FILE, "download", "GET /clients/export")
            return 200, "text/csv", config.CANARY_FILES[VIP_FILE]["content"], {
                "Content-Disposition": f"attachment; filename={VIP_FILE}"}
        if route == "/it-notes":
            if not s.auth_success:
                return 302, "text/html", "", {"Location": "/login"}
            if query.get("download"):
                self.engine.record_canary(s, IT_NOTES_FILE, "download", "GET /it-notes?download=1")
                return 200, "text/plain", config.CANARY_FILES[IT_NOTES_FILE]["content"], {
                    "Content-Disposition": f"attachment; filename={IT_NOTES_FILE}"}
            self.engine.record_canary(s, IT_NOTES_FILE, "read", "GET /it-notes")
            return 200, "text/html", _page("IT notes", (
                "<div class='card'><h2>IT department notes</h2>"
                f"<pre>{html.escape(config.CANARY_FILES[IT_NOTES_FILE]['content'])}</pre></div>")), {}
        if route == "/.env":
            self.engine.record_canary(s, "prod_db_credentials.env", "download", "GET /.env")
            return 200, "text/plain", config.CANARY_FILES["prod_db_credentials.env"]["content"], {}
        if route == "/track":
            tid = query.get("id", "")
            if "sqli" in kinds:
                frag = html.escape(tid[-30:])
                return 500, "text/html", _page("Tracking", _SQL_ERROR.format(frag=frag)), {}
            stu = config.STUDENTS.get(tid.strip().upper())
            if stu:
                body = (f"<div class='card'><h2>Student {html.escape(tid.strip().upper())}</h2><table>"
                        f"<tr><th>Name</th><td>{stu['name']}</td></tr>"
                        f"<tr><th>Faculty</th><td>{stu['faculty']['en']}</td></tr>"
                        f"<tr><th>Contract</th><td>{stu['contract']:,} UZS</td></tr>"
                        f"<tr><th>Paid</th><td>{stu['paid']:,} UZS</td></tr>"
                        f"<tr><th>Deadline</th><td>{stu['due']}</td></tr></table></div>")
                return 200, "text/html", _page("Tracking", body), {}
            body = (f"<div class='card'><h2>Student {html.escape(tid)}</h2><p>Status: contract record is "
                    "being updated</p></div>") if tid else (
                "<div class='card'><form><input name='id' placeholder='Student ID'>"
                "<button>Track</button></form></div>")
            return 200, "text/html", _page("Tracking", body), {}
        if route == "/search":
            q = html.escape(query.get("q", ""))
            return 200, "text/html", _page("Search", (
                f"<div class='card'><form><input name='q' value='{q}'><button>Search</button></form>"
                f"<p>No results for <b>{q}</b>.</p></div>")), {}
        if route == "/api/ping":
            host = self.normalize(query.get("host", "127.0.0.1"))
            out = (f"PING {html.escape(host.split(';')[0][:40])} 56(84) bytes of data.\n"
                   "64 bytes from 10.20.0.15: icmp_seq=1 ttl=64 time=0.388 ms\n")
            if "rce" in kinds:           # buyruq in'ektsiyasi "ishladi" deb ko'rsatamiz
                if "whoami" in host:
                    out += "www-data\n"
                if "uname" in host:
                    out += UNAME_A + "\n"
                if re.search(r"\bid\b", host):
                    out += "uid=33(www-data) gid=33(www-data) groups=33(www-data)\n"
                if "passwd" in host:
                    out += self.fs.nodes["/etc/passwd"]["c"]
            return 200, "text/plain", out, {}
        return 404, "text/html", _page("Not found", "<div class='card'><h2>404</h2>Page not found.</div>"), {}


def create_app(engine):
    """Berilgan dvigatel (rejim) uchun FastAPI ilovasi."""
    portal = WebPortal(engine)
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    server_header = "nginx/1.18.0 (Ubuntu)" if engine.is_hybrid else "Apache/2.2.22 (Debian)"

    @app.api_route("/{full_path:path}", methods=["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"])
    async def catch_all(request: Request, full_path: str):
        t0 = time.perf_counter()
        chunks, size = [], 0
        async for chunk in request.stream():          # tanani cheklangan hajmda o'qiymiz
            chunks.append(chunk)
            size += len(chunk)
            if size >= MAX_BODY_BYTES:
                break
        raw = b"".join(chunks)[:MAX_BODY_BYTES].decode("utf-8", "replace")
        form = {}
        if "application/x-www-form-urlencoded" in request.headers.get("content-type", ""):
            form = {k: v[0] for k, v in urllib.parse.parse_qs(raw, keep_blank_values=True).items()}
        query = dict(request.query_params)
        headers = {k.lower(): v for k, v in request.headers.items()}
        ip = request.client.host if request.client else "0.0.0.0"
        s, sid = portal.get_session(request.cookies.get(COOKIE), ip, headers.get("user-agent", ""))
        status, ctype, body, extra = portal.handle(s, request.method, "/" + full_path, query, form,
                                                   raw, headers, t0=t0)
        resp = Response(content=body, status_code=status, media_type=ctype)
        resp.headers["Server"] = server_header
        for k, v in extra.items():
            resp.headers[k] = v
        resp.set_cookie(COOKIE, sid, httponly=True)
        return resp

    return app
