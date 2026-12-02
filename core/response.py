"""
core/response.py — avtomatik javob moduli: Telegram ogohlantirishi va IP bloklash.

Faqat jonli (live) rejimda ishlaydi; benchmark natijalariga ta'sir qilmaydi.

  * HIGH yoki CRITICAL hodisa  -> IP qora ro'yxatga qo'shiladi (haqiqiy serverlar uchun firewall qoidasi)
                                 va xavfsizlik xodimining Telegramiga qisqa xabar yuboriladi.
  * Canary faylini yuklab olish -> hujumchi tuzoq portalning o'zida ham vaqtincha bloklanadi.

Honeypot tamoyili: tuzoq hujumchini oxirigacha kuzatadi, shuning uchun parol tanlash yoki kirishda
tuzoq yopilmaydi — IP faqat haqiqiy tizimlar uchun bloklanadi. Hujumchi ma'lumot o'g'irlashga
urinsa (canary faylini yuklab olsa, 4-bosqich), tuzoq ham unga eshikni yopadi.

Telegram sozlamasi (Streamlit Secrets yoki muhit o'zgaruvchilari):
  TELEGRAM_BOT_TOKEN = "123456:ABC..."   (@BotFather beradi)
  TELEGRAM_CHAT_ID   = "123456789"       (xabar boradigan chat yoki guruh; bir nechta bo'lsa vergul bilan:
                                          "111111111, 222222222, -1001234567890")
"""
import html
import json
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

import config

try:
    from zoneinfo import ZoneInfo
    _TZ = ZoneInfo("Asia/Tashkent")
except Exception:                                   # zoneinfo bo'lmasa — UTC
    _TZ = timezone.utc

ALERT_LEVELS = ("high", "critical")


def _short(text, n=120):
    text = " ".join(str(text or "").split())
    return text if len(text) <= n else text[: n - 1] + "…"


class ActiveResponse:
    def __init__(self, db, token="", chat_id="", soc_url="", sender=None, clock=time.time):
        self.db = db
        self.token = (token or "").strip()
        self.chat_id = str(chat_id or "").strip()
        self.soc_url = (soc_url or "").strip()
        self._send = sender or self._telegram_send
        self._clock = clock
        self._recent = {}                      # (ip, mitre) -> oxirgi xabar vaqti
        self.last_error = ""                   # oxirgi Telegram xatosining tushunarli sababi
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ holat
    @property
    def telegram_on(self):
        return bool(self.token and self.chat_id)

    def is_trap_blocked(self, ip):
        rows = self.db.fetch("SELECT trap_until FROM blocked_ips WHERE ip=?", (ip,))
        return bool(rows) and (rows[0]["trap_until"] or 0) > self._clock()

    def blocklist(self):
        return self.db.fetch("SELECT * FROM blocked_ips ORDER BY last_ts DESC")

    def notifications(self, limit=50):
        return self.db.fetch("SELECT * FROM notifications ORDER BY id DESC LIMIT ?", (limit,))

    def firewall_rules(self):
        """Haqiqiy serverlarga qo'yiladigan qoidalar (iptables va nginx)."""
        rows = self.blocklist()
        stamp = datetime.now(_TZ).strftime("%Y-%m-%d %H:%M")
        out = [f"# Honeypot qora ro'yxati — {stamp} — {len(rows)} ta IP", "", "# iptables (Linux server):"]
        out += [f"iptables -A INPUT -s {r['ip']} -j DROP    # {r['mitre_id'] or ''} {r['reason'] or ''}"
                for r in rows]
        out += ["", "# nginx (veb-server):"] + [f"deny {r['ip']};" for r in rows]
        return "\n".join(out) + "\n"

    # ------------------------------------------------------------------ boshqaruv
    def unblock(self, ip):
        self.db.execute("DELETE FROM blocked_ips WHERE ip=?", (ip,))

    def block(self, ip, reason, mitre_id, severity, trap=False):
        now = self._clock()
        trap_until = now + config.BLOCK_TRAP_TTL_MIN * 60 if trap else 0
        if self.db.fetch("SELECT 1 FROM blocked_ips WHERE ip=?", (ip,)):
            self.db.execute("UPDATE blocked_ips SET last_ts=?, reason=?, mitre_id=?, severity=?, hits=hits+1, "
                            "trap_until=MAX(trap_until, ?) WHERE ip=?",
                            (now, reason, mitre_id, severity, trap_until, ip))
        else:
            self.db.execute("INSERT INTO blocked_ips(ip, first_ts, last_ts, reason, mitre_id, severity, hits, "
                            "trap_until) VALUES (?,?,?,?,?,?,1,?)",
                            (ip, now, now, reason, mitre_id, severity, trap_until))

    # ------------------------------------------------------------------ hodisa
    def handle(self, event, det=None):
        """HoneypotEngine._log har bir yozuvdan keyin chaqiradi."""
        if event.get("source") != "live" or event.get("severity") not in ALERT_LEVELS:
            return
        ip = event.get("src_ip") or "?"
        mitre = event.get("mitre_id") or ""
        reason = event.get("mitre_name") or event.get("attack_type") or ""
        canary = bool(event.get("is_canary_triggered"))
        action = (getattr(det, "extra", None) or {}).get("action") if det is not None else None
        trap = canary and action != "read"            # o'qish — kuzatamiz; yuklab olish — eshikni yopamiz
        self.block(ip, reason, mitre, event["severity"], trap=trap)
        key = (ip, mitre)
        with self._lock:
            last = self._recent.get(key, 0)
            if self._clock() - last < config.ALERT_DEDUP_SEC:
                return                              # bir xil hujum uchun qayta-qayta xabar yubormaymiz
            self._recent[key] = self._clock()
        text, summary = self.format_alert(event, canary, trap)
        self.notify(text, ip, mitre, summary)

    # ------------------------------------------------------------------ xabar matni
    STAGES = {1: "Razvedka / parol tanlash", 2: "Ruxsatsiz kirish", 3: "Ichki resurslarni ko'zdan kechirish",
              4: "Ma'lumot o'g'irlash (canary)"}
    SEV_ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}

    def _stage(self, e):
        mitre = e.get("mitre_id") or ""
        if e.get("is_canary_triggered"):
            return 4
        if mitre.startswith("T1078"):
            return 2
        if mitre.startswith(("T1110", "T1190", "T1595")):
            return 1
        return 3

    def _attacker(self, e):
        """Sessiyadan hujumchi ma'lumotlari: oxirgi login/parol, urinishlar, qurilma."""
        info = {"user": None, "pwd": None, "fails": 0, "ok": 0, "client": None}
        sid = e.get("session_id")
        try:
            rows = self.db.fetch("SELECT username, password, success FROM credentials_captured WHERE session_id=? "
                                 "ORDER BY id", (sid,)) if sid else []
            if rows:
                last = next((r for r in reversed(rows) if r["success"]), rows[-1])
                info.update(user=last["username"], pwd=last["password"],
                            fails=sum(1 for r in rows if not r["success"]), ok=sum(1 for r in rows if r["success"]))
            ses = self.db.fetch("SELECT client_info FROM sessions WHERE session_id=?", (sid,)) if sid else []
            if ses:
                info["client"] = ses[0]["client_info"]
        except Exception:
            pass
        return info

    def format_alert(self, e, canary=False, trap=False):
        """Telegram uchun HTML xabar va jurnal uchun bir qatorli qisqa mazmun."""
        q = lambda v: html.escape(str(v), quote=False)   # noqa: E731
        sev = (e.get("severity") or "").lower()
        when = datetime.fromtimestamp(e.get("ts") or self._clock(), _TZ).strftime("%d.%m.%Y %H:%M:%S")
        a = self._attacker(e)
        stage = self._stage(e)
        name = e.get("mitre_name") or e.get("attack_type") or "-"
        lines = ["🚨 <b>XAKER HUJUMI ANIQLANDI</b>",
                 "━━━━━━━━━━━━━━━━━━",
                 f"{self.SEV_ICON.get(sev, '⚪')} <b>Xavf darajasi:</b> {q(sev.upper())}",
                 f"🎯 <b>Hujum turi:</b> {q(name)}",
                 f"🧬 <b>MITRE ATT&amp;CK:</b> <code>{q(e.get('mitre_id') or '-')}</code>",
                 f"🔗 <b>Hujum bosqichi:</b> {stage}/4 — {q(self.STAGES[stage])}",
                 "",
                 "👤 <b>HUJUMCHI MA'LUMOTLARI</b>",
                 f"🌐 <b>IP manzil:</b> <code>{q(e.get('src_ip') or '-')}</code>",
                 f"🕒 <b>Vaqt:</b> {q(when)} (Toshkent)"]
        if a["user"] is not None:
            lines += [f"🔑 <b>Login:</b> <code>{q(a['user'])}</code>",
                      f"🔐 <b>Parol:</b> <code>{q(a['pwd'] or '')}</code>",
                      f"🔁 <b>Urinishlar:</b> {a['fails']} ta xato, {a['ok']} ta muvaffaqiyatli"]
        if a["client"]:
            lines.append(f"💻 <b>Qurilma:</b> {q(_short(a['client'], 70))}")
        lines.append(f"📝 <b>Harakat:</b> <code>{q(_short(e.get('payload'), 90))}</code>")
        lines += ["━━━━━━━━━━━━━━━━━━", "⛔ IP qora ro'yxatga qo'shildi (haqiqiy serverlar uchun)"]
        if trap:
            lines.append(f"🔒 Canary fayl yuklab olinmoqchi edi — fayl berilmadi, tuzoq IP ni "
                         f"{config.BLOCK_TRAP_TTL_MIN} daqiqaga yopdi (403)")
        elif canary:
            lines.append("👁 Canary fayl ochildi — hujumchi kuzatilmoqda")
        if self.soc_url:
            lines.append(f"📊 <a href=\"{q(self.soc_url)}\">SOC monitorini ochish</a>")
        summary = f"{sev.upper()} · {e.get('mitre_id') or '-'} · {name} · {e.get('src_ip')}"
        if a["user"] is not None:
            summary += f" · {a['user']}:{a['pwd']}"
        return "\n".join(lines), summary

    # ------------------------------------------------------------------ Telegram
    def notify(self, text, ip="", mitre="", summary=None):
        summary = summary or text.split("\n")[0]
        if not self.telegram_on:
            self._record("telegram", "o'chirilgan", ip, mitre, summary)
            return
        threading.Thread(target=self._deliver, args=(text, ip, mitre, summary), daemon=True).start()

    def send_test(self):
        text = ("✅ <b>Alvora SOC: test xabari</b>\n"
                "Telegram ogohlantirishi ishlayapti. Hujum bo'lsa, shu yerga batafsil xabar keladi.")
        if not self.telegram_on:
            self._record("telegram", "o'chirilgan", "", "", "Test xabari")
            return False
        return self._deliver(text, "", "", "Test xabari")

    @property
    def chat_ids(self):
        """Bir nechta qabul qiluvchi: vergul, nuqtali vergul yoki bo'sh joy bilan ajratilgan ID lar."""
        return [c for c in self.chat_id.replace(";", ",").replace(" ", ",").split(",") if c.strip()]

    def _deliver(self, text, ip, mitre, summary=None):
        summary = summary or text.split("\n")[0]
        sent, errors = 0, []
        for cid in self.chat_ids:                    # har bir xodim yoki guruhga alohida
            try:
                if self._send(self.token, cid, text):
                    sent += 1
                else:
                    errors.append(f"{cid}: ok=false")
            except Exception as exc:                # tarmoq yo'q — tizim ishlashda davom etadi
                errors.append(f"{cid}: {self.explain(exc)}")
        ok = sent > 0
        self.last_error = "; ".join(errors)
        n = len(self.chat_ids)
        if ok and not errors:
            note = summary + (f" · {n} ta qabul qiluvchi" if n > 1 else "")
        elif ok:
            note = f"{summary} · {sent}/{n} ta yetdi [{self.last_error}]"
        else:
            note = f"[{self.last_error}] {summary}"
        self._record("telegram", "yuborildi" if ok else "xato", ip, mitre, note)
        return ok

    @staticmethod
    def explain(exc):
        """Telegram xatosini oddiy tilga o'giradi (SOC'da ko'rsatish uchun)."""
        code, desc = None, ""
        if isinstance(exc, urllib.error.HTTPError):
            code = exc.code
            try:
                desc = json.loads(exc.read().decode("utf-8", "replace")).get("description", "")
            except Exception:
                desc = str(exc.reason)
        elif isinstance(exc, urllib.error.URLError):
            return f"Tarmoq xatosi: {exc.reason}"
        else:
            return f"{type(exc).__name__}: {exc}"
        low = desc.lower()
        if code == 401 or "unauthorized" in low or "not found" == low.strip():
            hint = "TOKEN noto'g'ri (BotFather bergan tokenni qayta nusxalang)"
        elif "chat not found" in low:
            hint = "CHAT_ID noto'g'ri yoki botda Start bosilmagan"
        elif code == 403 or "forbidden" in low or "blocked" in low or "initiate" in low:
            hint = "Botda Start bosilmagan yoki bot bloklangan"
        else:
            hint = "Telegram so'rovni rad etdi"
        return f"{hint} — Telegram {code}: {desc}"

    def config_summary(self):
        tok = self.token
        masked = f"{tok[:6]}…{tok[-4:]}" if len(tok) > 12 else ("yo'q" if not tok else "juda qisqa")
        ids = self.chat_ids
        who = ", ".join(ids) if ids else "yo‘q"
        return f"token: {masked} · chat_id ({len(ids)}): {who}"

    @staticmethod
    def _telegram_send(token, chat_id, text):
        data = urllib.parse.urlencode({"chat_id": chat_id, "text": text, "parse_mode": "HTML",
                                       "disable_web_page_preview": "true"}).encode()
        req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=data)
        with urllib.request.urlopen(req, timeout=config.TELEGRAM_TIMEOUT_SEC) as r:
            return bool(json.loads(r.read().decode("utf-8", "replace")).get("ok"))

    def _record(self, channel, status, ip, mitre, text):
        self.db.execute("INSERT INTO notifications(ts, channel, status, ip, mitre_id, text) VALUES (?,?,?,?,?,?)",
                        (self._clock(), channel, status, ip, mitre, text))
