"""
dashboard/app.py — Alvora Universiteti moliya portali va SOC monitoring paneli (Streamlit + Plotly), UZ/EN.

Bitta ilovada ikki bo'lim:
  1) Korporativ portal — tashrif buyuruvchi (yoki hujumchi) ishlaydigan veb-sensor. Barcha so'rovlar
     core/web_honeypot.py dagi aynan o'sha WebPortal mantiqidan o'tadi va bazaga yoziladi.
  2) SOC monitoring markazi — jonli kill-chain, hodisalar oqimi va ilmiy baholash (benchmark).

Ishga tushirish:  python main.py dashboard    (yoki: streamlit run dashboard/app.py)
"""
import hmac
import html
import json
import os
import time
import sys
import urllib.parse
from datetime import datetime

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import plotly.io as pio
import streamlit as st

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config  # noqa: E402
from analytics import evaluator  # noqa: E402
from analytics.mitre_mapper import TECHNIQUES  # noqa: E402
from core.database import get_db  # noqa: E402
from core.engine import HoneypotEngine  # noqa: E402
from core.response import ActiveResponse  # noqa: E402
from core.web_honeypot import IT_NOTES_FILE, VIP_FILE, WebPortal, sql_error_text, vip_clients_rows  # noqa: E402
from simulator import attack_generator as sim  # noqa: E402

st.set_page_config(page_title="Alvora Universiteti", page_icon="🎓", layout="wide")

# Saytning ikki qismi:
#   /               — ochiq moliya portali (tashrif buyuruvchi yoki hujumchi faqat shuni ko'radi);
#   /?view=soc      — yashirin SOC bo'limi: kiberxavfsizlik xodimi maxfiy kalitini kiritib kiradi.
def _soc_key():
    """Kalit tartibi: Streamlit Secrets -> muhit o'zgaruvchisi -> config.py."""
    try:
        val = st.secrets.get("SOC_ACCESS_KEY")
        if val:
            return str(val).strip()
    except Exception:
        pass
    return str(os.environ.get("SOC_ACCESS_KEY") or getattr(config, "SOC_ACCESS_KEY", "alvora-soc-2026")).strip()


SOC_ACCESS_KEY = _soc_key()


def _secret(name):
    """Streamlit Secrets -> muhit o'zgaruvchisi -> config.py (Telegram sozlamalari uchun).
    Kalit Secrets'ning ichki bo'limida ([telegram] kabi) yoki kichik harfda yozilgan bo'lsa ham topiladi."""
    def clean(v):
        return str(v).strip().strip('"').strip("'").strip()
    try:
        sec = st.secrets
        for key in (name, name.lower()):
            if key in sec and not hasattr(sec[key], "keys"):
                return clean(sec[key])
        for _k, sub in sec.items():                       # ichki bo'limlar
            if hasattr(sub, "keys"):
                for key in (name, name.lower(), name.replace("TELEGRAM_", "").lower()):
                    if key in sub:
                        return clean(sub[key])
    except Exception:
        pass
    return clean(os.environ.get(name) or getattr(config, name, "") or "")
SOC_MAX_TRIES, SOC_LOCK_SEC = 5, 60
WANT_SOC = st.query_params.get("view") == "soc"
SOC_VIEW = bool(WANT_SOC and st.session_state.get("soc_auth"))

DISPLAY_TZ = "Asia/Tashkent"
MODE_COLORS = {config.MODE_TRADITIONAL: "#f59e0b", config.MODE_HYBRID: "#38bdf8"}
SEV_COLORS = {"info": "#64748b", "low": "#38bdf8", "medium": "#facc15", "high": "#fb923c",
              "critical": "#ef4444"}
SEV_ORDER = ["info", "low", "medium", "high", "critical"]
_tpl = go.layout.Template(pio.templates["plotly_dark"])
_tpl.layout.paper_bgcolor = "rgba(0,0,0,0)"
_tpl.layout.plot_bgcolor = "rgba(15,23,42,0.35)"
_tpl.layout.font = dict(family="Inter, system-ui, sans-serif", color="#e2e8f0")
pio.templates["soc_dark"] = _tpl
TEMPLATE = "soc_dark"
RECON_TYPES = {"sqli", "xss", "lfi", "rce", "scanner", "brute_force"}
DISCOVERY_TYPES = {"discovery", "privesc", "credential_dump"}
INTERNAL_PATHS = ("/portal", "/backup", "/clients", "/it-notes")

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;600&display=swap');
:root{--bg0:#060913;--bg1:#0f172a;--glass:rgba(15,23,42,.58);--glass2:rgba(30,41,59,.42);--line:rgba(56,189,248,.16);
--line2:rgba(148,163,184,.18);--neon:#38bdf8;--neon2:#818cf8;--txt:#e2e8f0;--mut:#94a3b8;--crit:#ef4444;--ok:#22c55e}
html,body,.stApp,[data-testid="stMarkdownContainer"],button,input,textarea,select{font-family:'Inter',system-ui,sans-serif}
code,pre,.mono{font-family:'JetBrains Mono',ui-monospace,monospace!important}
.stApp{color:var(--txt);background:
 radial-gradient(1100px 520px at 8% -8%,rgba(56,189,248,.11),transparent 60%),
 radial-gradient(900px 480px at 100% 0%,rgba(129,140,248,.10),transparent 60%),
 linear-gradient(165deg,#060913 0%,#0a1020 50%,#0f172a 100%) fixed}
.stApp p,.stApp li,.stApp label,.stApp h1,.stApp h2,.stApp h3,.stApp h4,.stApp span{color:inherit}
[data-testid="stHeader"]{background:transparent}
[data-testid="stSidebar"]{background:linear-gradient(180deg,#070b16 0%,#0b1324 100%);border-right:1px solid var(--line)}
[data-testid="stSidebar"] *{color:var(--txt)}
.block-container{padding-top:1.4rem;max-width:1480px}
h1,h2,h3,h4{letter-spacing:-.01em}
/* tablar */
.stTabs [data-baseweb="tab-list"]{gap:6px;border-bottom:1px solid var(--line)}
.stTabs [data-baseweb="tab"]{background:var(--glass2);border:1px solid var(--line2);border-bottom:none;
 border-radius:10px 10px 0 0;padding:8px 16px;color:var(--mut)}
.stTabs [aria-selected="true"]{background:linear-gradient(180deg,rgba(56,189,248,.18),rgba(15,23,42,.6));
 color:#fff!important;border-color:rgba(56,189,248,.45)}
.stTabs [data-baseweb="tab-highlight"]{background:var(--neon);box-shadow:0 0 12px var(--neon)}
/* shishasimon kartochkalar */
[data-testid="stForm"],[data-testid="stMetric"],[data-testid="stExpander"] details,.glass{
 background:var(--glass);border:1px solid var(--line);border-radius:16px;backdrop-filter:blur(10px);
 -webkit-backdrop-filter:blur(10px);box-shadow:0 8px 30px rgba(2,6,23,.45)}
[data-testid="stMetric"]{padding:14px 18px}
[data-testid="stMetricValue"]{color:#fff;font-weight:700}
[data-testid="stMetricLabel"] p{color:var(--mut);text-transform:uppercase;font-size:.74rem;letter-spacing:.06em}
[data-testid="stForm"]{padding:18px 20px}
input,textarea,[data-baseweb="input"],[data-baseweb="select"]>div{background:rgba(2,6,23,.55)!important;
 color:var(--txt)!important;border-color:var(--line2)!important;border-radius:10px!important}
input:focus{box-shadow:0 0 0 2px rgba(56,189,248,.35)!important}
.stButton>button,.stDownloadButton>button,[data-testid="stFormSubmitButton"]>button{border-radius:10px;
 border:1px solid var(--line2);background:var(--glass2);color:var(--txt);font-weight:600;transition:all .15s}
.stButton>button:hover,.stDownloadButton>button:hover{border-color:var(--neon);color:#fff;box-shadow:0 0 14px rgba(56,189,248,.35)}
button[kind="primary"],button[kind="primaryFormSubmit"]{background:linear-gradient(90deg,#0ea5e9,#6366f1)!important;
 border:none!important;color:#fff!important;box-shadow:0 0 18px rgba(56,189,248,.35)}
[data-testid="stDataFrame"]{border:1px solid var(--line);border-radius:12px;overflow:hidden}
[data-testid="stCode"] pre,.stCode pre{background:rgba(2,6,23,.75)!important;border:1px solid var(--line2);border-radius:12px}
[data-testid="stAlert"]{border-radius:12px;backdrop-filter:blur(6px)}
hr{border-color:var(--line)!important}
/* KPI */
.kpi{background:var(--glass);border:1px solid var(--line);border-radius:16px;padding:14px 18px;
 backdrop-filter:blur(10px);box-shadow:0 8px 30px rgba(2,6,23,.45)}
.kpi .v{font-size:1.9rem;font-weight:800;line-height:1.1;color:#fff}
.kpi .l{color:var(--mut);font-size:.74rem;text-transform:uppercase;letter-spacing:.07em}
.kpi .s{color:var(--mut);font-size:.8rem;margin-top:4px}
.kpi.crit .v{color:#f87171;text-shadow:0 0 14px rgba(239,68,68,.6)}
.kpi.neon .v{color:var(--neon);text-shadow:0 0 14px rgba(56,189,248,.45)}
/* portal */
.nx-head{position:relative;overflow:hidden;border-radius:18px;padding:22px 26px;margin-bottom:16px;
 background:linear-gradient(120deg,rgba(14,165,233,.22),rgba(99,102,241,.20) 55%,rgba(15,23,42,.65));
 border:1px solid rgba(56,189,248,.35);box-shadow:0 0 40px rgba(56,189,248,.12)}
.nx-head::before{content:'';position:absolute;left:0;top:0;right:0;height:4px;background:linear-gradient(90deg,#f5c451,#38bdf8,#818cf8)}
.nx-head .b{font-size:1.75rem;font-weight:800;color:#fff;letter-spacing:-.02em}
.nx-head .t{color:#bae6fd;font-size:.98rem;margin-top:2px}
.nx-head .n{color:#93c5fd;font-size:.85rem;margin-top:12px;letter-spacing:.03em}
.nx-hero{background:var(--glass);border:1px solid var(--line);border-radius:16px;padding:20px 24px;margin-bottom:14px;
 backdrop-filter:blur(10px)}
.nx-hero h3{margin:0 0 6px 0;color:#fff}
.nx-ops{background:linear-gradient(90deg,rgba(34,197,94,.16),rgba(15,23,42,.6));border:1px solid rgba(34,197,94,.4);
 border-radius:14px;padding:14px 20px;margin-bottom:10px}
.ship{background:var(--glass);border:1px solid var(--line);border-radius:16px;padding:16px 18px;margin-top:8px}
.ship .hd{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px}
.ship .id{font-family:'JetBrains Mono',monospace;font-weight:700;color:#fff;font-size:1.05rem}
.ship .grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px 18px}
.ship .k{color:var(--mut);font-size:.74rem;text-transform:uppercase;letter-spacing:.06em}
.ship .v{color:var(--txt);font-size:.93rem}
.bar{height:6px;border-radius:6px;background:rgba(148,163,184,.18);margin:12px 0 2px 0;overflow:hidden}
.bar>i{display:block;height:100%;background:linear-gradient(90deg,#0ea5e9,#22c55e);box-shadow:0 0 10px rgba(56,189,248,.6)}
/* nishonlar */
.badge{display:inline-block;padding:3px 10px;border-radius:999px;font-size:.72rem;font-weight:700;letter-spacing:.06em;
 text-transform:uppercase;border:1px solid}
.b-ok{color:#86efac;border-color:rgba(34,197,94,.5);background:rgba(34,197,94,.12)}
.b-info{color:#93c5fd;border-color:rgba(56,189,248,.5);background:rgba(56,189,248,.12)}
.b-warn{color:#fcd34d;border-color:rgba(245,158,11,.5);background:rgba(245,158,11,.12)}
.b-crit{color:#fecaca;border-color:rgba(239,68,68,.7);background:rgba(239,68,68,.2)}
/* SOC */
.soc-hero{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;
 background:var(--glass);border:1px solid var(--line);border-radius:18px;padding:18px 22px;margin-bottom:14px;
 backdrop-filter:blur(10px)}
.soc-hero .t{font-size:1.6rem;font-weight:800;color:#fff;letter-spacing:-.02em}
.soc-hero .s{color:var(--mut);font-size:.9rem;margin-top:2px}
.pill{display:inline-flex;align-items:center;gap:8px;padding:8px 14px;border-radius:999px;font-weight:700;font-size:.85rem;border:1px solid}
.pill.ok{color:#86efac;border-color:rgba(34,197,94,.5);background:rgba(34,197,94,.1)}
.pill.hit{color:#fecaca;border-color:#ef4444;background:rgba(239,68,68,.18);animation:glow 1.4s ease-in-out infinite}
.pill i{width:9px;height:9px;border-radius:50%;background:currentColor;display:inline-block}
.pill.hit i{animation:blink 1s steps(2,start) infinite}
.sec{font-weight:700;font-size:1.05rem;color:#fff;margin:6px 0 10px 0;letter-spacing:.01em}
.sec .neon{color:var(--neon)}
.kc{display:flex;gap:10px;align-items:stretch;margin:6px 0 14px 0;flex-wrap:wrap}
.kc .st{flex:1 1 200px;border-radius:16px;padding:14px 16px;border:1px solid;transition:all .3s}
.kc .idle{background:rgba(30,41,59,.40);border-color:rgba(148,163,184,.22)}
.kc .idle .name{color:#cbd5e1}
.kc .hit{background:linear-gradient(160deg,rgba(153,27,27,.55),rgba(69,10,10,.65));border-color:#ef4444;
 animation:glow 1.6s ease-in-out infinite}
.kc .num{display:flex;justify-content:space-between;align-items:center;font-size:.72rem;color:var(--mut);
 text-transform:uppercase;letter-spacing:.08em}
.kc .tag{font-family:'JetBrains Mono',monospace;font-size:.72rem;color:#93c5fd}
.kc .hit .tag{color:#fecaca}
.kc .name{font-weight:700;font-size:1rem;margin:6px 0 8px 0;color:#fff}
.kc .meta{font-size:.84rem;color:#cbd5e1}
.kc .dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px;vertical-align:middle}
.kc .idle .dot{background:#64748b}
.kc .hit .dot{background:#ef4444;box-shadow:0 0 10px #ef4444;animation:blink 1s steps(2,start) infinite}
.kc .arrow{align-self:center;color:#475569;font-size:1.3rem}
.kc .arrow.on{color:#ef4444;text-shadow:0 0 10px rgba(239,68,68,.8)}
@media (max-width:900px){.kc .arrow{display:none}.ship .grid{grid-template-columns:1fr}}
.crit-banner{display:flex;align-items:center;gap:14px;border:1px solid #ef4444;border-radius:16px;padding:14px 18px;
 margin:4px 0 14px 0;background:linear-gradient(90deg,rgba(239,68,68,.30),rgba(127,29,29,.35) 60%,rgba(15,23,42,.6));
 color:#fee2e2;font-weight:700;animation:glow 1.3s ease-in-out infinite}
.crit-banner .ic{font-size:1.5rem;animation:blink 1s steps(2,start) infinite}
.crit-banner .sub{font-weight:500;color:#fecaca;font-size:.85rem;margin-top:2px}
.soc-gate{text-align:center;margin:8vh auto 22px auto;max-width:560px}
.soc-gate .ic{font-size:3rem;filter:drop-shadow(0 0 18px rgba(56,189,248,.6))}
.soc-gate .t{font-size:1.6rem;font-weight:800;color:#fff;margin-top:8px}
.soc-gate .s{color:var(--mut);font-size:.92rem;margin-top:6px}
.blocked{max-width:640px;margin:60px auto;text-align:center;background:var(--glass);border:1px solid rgba(239,68,68,.55);
 border-radius:18px;padding:36px 30px;box-shadow:0 0 40px rgba(239,68,68,.18)}
.blocked .ic{font-size:3rem}.blocked .t{font-size:1.6rem;font-weight:800;color:#f87171;margin-top:8px}
.blocked .s{color:var(--mut);margin-top:8px}
@keyframes glow{0%,100%{box-shadow:0 0 0 rgba(239,68,68,0)}50%{box-shadow:0 0 26px rgba(239,68,68,.6)}}
@keyframes blink{to{visibility:hidden}}
</style>""", unsafe_allow_html=True)

# ==========================================================================
#  Sidebar: til va ma'lumot manbai
# ==========================================================================
if SOC_VIEW:
    with st.sidebar:
        lang_label = st.radio("🌐 Til / Language", ["O'zbekcha", "English"], horizontal=True)
    lang = "uz" if lang_label == "O'zbekcha" else "en"
else:
    st.markdown("<style>[data-testid='stSidebar'],[data-testid='stSidebarCollapsedControl'],"
                "[data-testid='collapsedControl'],[data-testid='stToolbar'],[data-testid='stDecoration']"
                "{display:none!important}</style>", unsafe_allow_html=True)
    _sp, _lc = st.columns([8, 1])
    lang = "en" if _lc.segmented_control("lang", ["UZ", "EN"], default="UZ", key="portal_lang",
                                         label_visibility="collapsed") == "EN" else "uz"


def T(key):
    return config.t(key, lang)


MODE_LABEL = {config.MODE_TRADITIONAL: T("mode_traditional"), config.MODE_HYBRID: T("mode_ai_hybrid")}


def soc_gate():
    """Yashirin SOC bo'limiga kirish: maxfiy kalit, 5 ta xato urinishdan keyin 60 soniya blok."""
    st.markdown(f"<div class='soc-gate'><div class='ic'>🛡️</div><div class='t'>{T('soc_login_title')}</div>"
                f"<div class='s'>{T('soc_login_sub')}</div></div>", unsafe_allow_html=True)
    _l, mid, _r = st.columns([1, 1.3, 1])
    with mid:
        locked = st.session_state.get("soc_lock_until", 0) - time.time()
        with st.form("soc_login"):
            key = st.text_input(T("soc_key"), type="password")
            ok = st.form_submit_button(T("soc_enter"), type="primary", width="stretch")
        if locked > 0:
            st.error(T("soc_locked").format(sec=int(locked) + 1))
        elif ok:
            entered = key.strip().strip('"').strip("'").strip()
            if hmac.compare_digest(entered.encode("utf-8"), SOC_ACCESS_KEY.encode("utf-8")):
                st.session_state["soc_auth"] = True
                st.session_state["soc_fails"] = 0
                st.rerun()
            fails = st.session_state.get("soc_fails", 0) + 1
            st.session_state["soc_fails"] = fails
            if fails >= SOC_MAX_TRIES:
                st.session_state["soc_lock_until"] = time.time() + SOC_LOCK_SEC
                st.session_state["soc_fails"] = 0
                st.error(T("soc_locked").format(sec=SOC_LOCK_SEC))
            else:
                st.error(T("soc_bad").format(left=SOC_MAX_TRIES - fails))
    st.stop()


if WANT_SOC and not SOC_VIEW:
    soc_gate()


# ==========================================================================
#  Benchmark (300 ssenariy, seed 42) — bazada bo'lmasa bir marta yaratiladi
#  (Streamlit Cloud'da ilova bo'sh bazadan ishga tushsa ham natijalar 58,5 -> 80,9 bo'lib qoladi)
# ==========================================================================
@st.cache_resource(show_spinner=False)
def ensure_benchmark():
    if not evaluator.list_batches("benchmark"):
        sim.run_benchmark(runs=300, seed=42, replace=True)
    return True


ensure_benchmark()


# ==========================================================================
#  Korporativ portal sensori (AI-Hybrid dvigateli, jonli manba)
# ==========================================================================
@st.cache_resource(show_spinner=False)
def _responder_cached():
    return ActiveResponse(get_db(), _secret("TELEGRAM_BOT_TOKEN"), _secret("TELEGRAM_CHAT_ID"),
                          _secret("SOC_PUBLIC_URL"))


def responder_service():
    """Avtomatik javob: Telegram ogohlantirishi + IP bloklash (faqat jonli portal hodisalari uchun).
    Secrets o'zgarsa (yangi token yoki chat_id), ilovani qayta ishga tushirmasdan darhol qo'llanadi."""
    r = _responder_cached()
    r.token, r.chat_id, r.soc_url = (_secret("TELEGRAM_BOT_TOKEN"), _secret("TELEGRAM_CHAT_ID"),
                                     _secret("SOC_PUBLIC_URL"))
    return r


@st.cache_resource(show_spinner=False)
def portal_service():
    engine = HoneypotEngine(config.MODE_HYBRID, source="live", db=get_db(), responder=_responder_cached())
    return engine, WebPortal(engine)


def _client_identity():
    headers = {}
    try:
        headers = {str(k).lower(): v for k, v in st.context.headers.items() if isinstance(v, str)}
    except Exception:
        pass
    ip = headers.get("x-forwarded-for", "").split(",")[0].strip()
    if not ip:
        try:
            ip = st.context.ip_address
        except Exception:
            ip = None
    ip = ip if isinstance(ip, str) and ip else "127.0.0.1"
    ua = headers.get("user-agent")
    return ip[:64], (ua if isinstance(ua, str) and ua else "Mozilla/5.0")


def _portal_session():
    if "hp_session" not in st.session_state:
        engine, _ = portal_service()
        ip, ua = _client_identity()
        st.session_state["hp_session"] = engine.open_session("web", ip, ua[:200])
        st.session_state["hp_ua"] = ua
    return st.session_state["hp_session"]


def portal_call(method, path, query=None, form=None):
    """Portal harakatini WebPortal orqali o'tkazadi: klassifikatsiya, MITRE va canary — bazaga."""
    responder_service()                                   # Secrets'dagi eng so'nggi Telegram sozlamalari
    _, portal = portal_service()
    s = _portal_session()
    headers = {"user-agent": st.session_state.get("hp_ua", "Mozilla/5.0")}
    status, _ctype, body, extra = portal.handle(s, method, path, dict(query or {}), dict(form or {}), "",
                                                headers)
    return status, body, extra


def student_card(tid):
    """Talaba kontrakt reestridagi yozuv uchun HTML kartochka."""
    sd = config.STUDENTS[tid]
    ratio = sd["paid"] / sd["contract"]
    badge, status = (("b-ok", T("stu_ok")) if ratio >= 1 else
                     ("b-warn", T("stu_low")) if ratio < 0.5 else ("b-info", T("stu_part")))

    def money(v):
        return f"{v:,}".replace(",", " ") + " " + T("sum")

    fields = [(T("stu_name"), sd["name"]), (T("stu_faculty"), sd["faculty"][lang]),
              (T("stu_course"), f"{sd['course']} / {sd['group']}"), (T("stu_contract"), money(sd["contract"])),
              (T("stu_paid"), money(sd["paid"])), (T("stu_debt"), money(sd["contract"] - sd["paid"])),
              (T("stu_due"), sd["due"])]
    cells = "".join(f"<div><div class='k'>{html.escape(k)}</div><div class='v'>{html.escape(v)}</div></div>"
                    for k, v in fields)
    return (f"<div class='ship'><div class='hd'><span class='id'>🎓 {html.escape(tid)}</span>"
            f"<span class='badge {badge}'>{html.escape(status)}</span></div>"
            f"<div class='grid'>{cells}</div><div class='bar'><i style='width:{int(min(1, ratio) * 100)}%'></i>"
            f"</div></div>")


def _safe_inline(text):
    """Foydalanuvchi kiritgan matnni markdown ichida xavfsiz ko'rsatish."""
    return "`" + str(text).replace("`", "'")[:80] + "`"


# ==========================================================================
#  Sidebar: sensorlar va boshqaruv
# ==========================================================================
if SOC_VIEW:
    with st.sidebar:
        source_opts = {"benchmark": T("source_benchmark"), "live": T("source_live"), "all": T("source_all")}
        source = st.selectbox(T("data_source"), list(source_opts), format_func=source_opts.get)

        st.markdown(f"**{T('server_status')}**")
        st.markdown(f"🟢 {T('sensor_portal')} — {T('online')}")
        status = sim.servers_status()
        with st.expander(f"{T('ext_sensors')} ({sum(status.values())}/{len(status)})"):
            for key, up in status.items():
                mode, proto = key.split(":")
                st.markdown(f"{'🟢' if up else '⚫'} {MODE_LABEL[mode]} · {proto.upper()} "
                            f"`:{config.ports_for(mode)[proto]}` — {T('online') if up else T('offline')}")
            live_runs = st.number_input(T("live_runs"), 2, 100, 8)
            if st.button(T("run_live_sim"), width="stretch"):
                if not all(status.values()):
                    st.error(T("servers_down"))
                else:
                    bar = st.progress(0.0, text=T("sim_running"))
                    sim.run_live(runs=int(live_runs), progress=lambda p: bar.progress(p, text=T("sim_running")))
                    st.cache_data.clear()
                    st.success(T("sim_done"))
        st.caption(f"{T('llm_status')}: " + (T("llm_on") if config.OPENAI_API_KEY else T("llm_off")))

        st.divider()
        st.markdown(f"**{T('controls')}**")
        bench_runs = st.number_input(T("benchmark_runs"), 20, 2000, 300, step=20)
        if st.button(T("seed_benchmark"), width="stretch"):
            bar = st.progress(0.0)
            # replace=True: tugma qayta bosilsa ham natija ikki marta sanalmaydi (n va p o'zgarmaydi)
            sim.run_benchmark(runs=int(bench_runs), seed=42, progress=bar.progress, replace=True)
            st.cache_data.clear()
            st.success(T("bench_done"))
        with st.expander(T("reset_live")):
            if st.button(T("reset_live"), width="stretch"):
                get_db().delete_source("live")
                st.session_state.pop("hp_session", None)
                st.session_state.pop("portal_auth", None)
                st.cache_data.clear()
                st.success(T("reset_live_done"))
        with st.expander(T("reset_db")):
            if st.checkbox(T("confirm_reset")) and st.button(T("reset_db"), width="stretch"):
                get_db().reset()
                st.cache_data.clear()
                st.cache_resource.clear()
                st.success(T("reset_done"))
        if st.button("🔄 " + T("refresh"), width="stretch"):
            st.cache_data.clear()
        if st.button("🔒 " + T("soc_logout"), width="stretch"):
            st.session_state.pop("soc_auth", None)
            st.rerun()


# ==========================================================================
#  Ma'lumot yuklash (keshlangan)
# ==========================================================================
def _where(src):
    return ("", ()) if src == "all" else (" WHERE source=?", (src,))


def _local_time(series):
    return pd.to_datetime(series, unit="s", utc=True).dt.tz_convert(DISPLAY_TZ).dt.tz_localize(None)


@st.cache_data(ttl=5)
def load_logs(src):
    w, p = _where(src)
    df = pd.DataFrame(get_db().fetch(f"SELECT * FROM attack_logs{w} ORDER BY ts", p))
    if not df.empty:
        df["time"] = _local_time(df["ts"])
    return df


@st.cache_data(ttl=5)
def load_sessions(src):
    w, p = _where(src)
    return pd.DataFrame(get_db().fetch(f"SELECT * FROM sessions{w}", p))


@st.cache_data(ttl=5)
def load_creds(src):
    w, p = _where(src)
    return pd.DataFrame(get_db().fetch(f"SELECT * FROM credentials_captured{w} ORDER BY ts DESC", p))


@st.cache_data(ttl=5)
def load_eval(src):
    # Benchmark: faqat eng so'nggi batch (bazada bir nechta benchmark qolgan bo'lsa ham
    # panel bitta nazorat qilinadigan tajribani ko'rsatadi). Jonli: barcha batchlar birga.
    batch = evaluator.latest_batch("benchmark") if src == "benchmark" else None
    return evaluator.evaluate(src, batch_id=batch)


_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def csv_safe(df):
    """CSV/Excel formula in'ektsiyasidan himoya (CWE-1236).

    Hujumchi parol yoki buyruq sifatida '=HYPERLINK(...)' yuborishi mumkin; tahlilchi CSV ni
    Excel'da ochganda u formula sifatida bajarilmasligi uchun matn boshiga ' qo'shiladi.
    """
    out = df.copy()
    for col in out.columns:
        if out[col].dtype == object or pd.api.types.is_string_dtype(out[col]):
            out[col] = out[col].map(lambda v: "'" + v if isinstance(v, str) and v.startswith(_FORMULA_PREFIXES)
                                    else v)
    return out


def kpi_card(col, label, value, sub=""):
    col.markdown(f"<div class='kpi'><div class='l'>{label}</div><div class='v'>{value}</div>"
                 f"<div class='s'>{sub}</div></div>", unsafe_allow_html=True)


main_tabs = [st.container(), st.container()]          # SOC bo'limida portal chizilmaydi

# ==========================================================================
#  1-BO'LIM. Alvora Universiteti — moliya portali
# ==========================================================================
if not SOC_VIEW:
    with main_tabs[0]:
        if responder_service().is_trap_blocked(_client_identity()[0]):
            portal_call("GET", "/portal")                    # urinish jurnalga yoziladi (403)
            st.markdown(f"<div class='blocked'><div class='ic'>⛔</div><div class='t'>{T('blocked_title')}</div>"
                        f"<div class='s'>{T('blocked_text')}</div></div>", unsafe_allow_html=True)
            st.stop()
        st.markdown(f"<div class='nx-head'><div class='b'>🎓 {T('portal_brand')}</div>"
                    f"<div class='t'>{T('portal_tagline')}</div><div class='n'>{T('portal_nav')}</div></div>",
                    unsafe_allow_html=True)

        if not st.session_state.get("portal_auth"):
            st.markdown(f"<div class='nx-hero'><h3>{T('portal_hero')}</h3>{T('portal_hero_text')}</div>",
                        unsafe_allow_html=True)
            m1, m2, m3 = st.columns(3)
            m1.metric(T("portal_stat1"), "4 812")
            m2.metric(T("portal_stat2"), "7")
            m3.metric(T("portal_stat3"), "86%")

            left, right = st.columns(2, gap="large")
            with left:
                st.subheader(T("track_title"))
                with st.form("track_form", clear_on_submit=False):
                    tid = st.text_input(T("track_label"), placeholder=T("track_placeholder"))
                    tracked = st.form_submit_button(T("track_button"), type="primary")
                if tracked:
                    if not tid.strip():
                        st.session_state["track_result"] = ("empty", "")
                    else:
                        code, _body, _ = portal_call("GET", "/track", {"id": tid})
                        if code == 500:
                            st.session_state["track_result"] = ("error", tid)
                        elif tid.strip().upper() in config.STUDENTS:
                            st.session_state["track_result"] = ("ok", tid.strip().upper())
                        else:
                            st.session_state["track_result"] = ("missing", tid)
                kind, value = st.session_state.get("track_result", (None, ""))
                if kind == "empty":
                    st.info(T("track_empty"))
                elif kind == "error":
                    st.error(T("db_error"))
                    st.code(sql_error_text(value), language="text", wrap_lines=True)
                elif kind == "missing":
                    st.warning(T("track_notfound").replace("**{tid}**", _safe_inline(value)))
                elif kind == "ok":
                    st.markdown(student_card(value), unsafe_allow_html=True)

            with right:
                st.subheader(T("login_title"))
                with st.form("login_form", clear_on_submit=False):
                    user = st.text_input(T("login_user"))
                    pwd = st.text_input(T("login_pass"), type="password")
                    signed = st.form_submit_button(T("login_button"), type="primary")
                st.caption(T("login_note"))
                if signed:
                    code, _body, extra = portal_call("POST", "/login", form={"username": user, "password": pwd})
                    if code == 302 and extra.get("Location") == "/portal":
                        st.session_state["portal_auth"] = True
                        st.session_state["portal_user"] = user.split("'")[0].strip() or "admin"
                        st.session_state["ops_section"] = None
                        portal_call("GET", "/portal")
                        st.rerun()
                    else:
                        st.error(T("login_failed"))
        else:
            top_l, top_r = st.columns([5, 1])
            top_l.markdown(f"<div class='nx-ops'><b>⚙️ {T('ops_title')}</b><br>"
                           f"{html.escape(T('ops_welcome').replace('**{user}**', st.session_state['portal_user'][:40]))}"
                           f"</div>", unsafe_allow_html=True)
            if top_r.button(T("logout"), width="stretch"):
                for k in ("portal_auth", "portal_user", "ops_section", "notes_open"):
                    st.session_state.pop(k, None)
                st.rerun()

            sections = {"/backup": T("ops_sec_backup"), "/clients": T("ops_sec_clients"),
                        "/it-notes": T("ops_sec_notes")}
            chosen = st.segmented_control(T("ops_title"), list(sections), format_func=sections.get, default="/backup",
                                          label_visibility="collapsed", key="ops_choice")
            chosen = chosen or "/backup"
            if st.session_state.get("ops_section") != chosen:
                st.session_state["ops_section"] = chosen
                if chosen != "/it-notes":                     # IT eslatmasi faqat "ochish" bosilganda o'qiladi
                    portal_call("GET", chosen)

            _, portal = portal_service()
            if chosen == "/backup":
                st.caption(T("backup_intro"))
                files = portal.fs.children("/srv/backup")
                hdr = st.columns([4, 2, 2, 2])
                for h, name in zip(hdr, [T("col_file"), T("col_size"), T("col_created"), ""]):
                    h.markdown(f"**{name}**")
                for name in files:
                    content = (config.CANARY_FILES[name]["content"] if name in config.CANARY_FILES
                               else portal.fs.nodes[f"/srv/backup/{name}"]["c"])
                    c1, c2, c3, c4 = st.columns([4, 2, 2, 2])
                    c1.markdown(f"📄 `{name}`")
                    c2.write(f"{len(content) * 911:,} B")
                    c3.write("2026-11-20 02:30")
                    c4.download_button(T("download"), content.encode("utf-8", "replace"), file_name=name,
                                       key=f"dl_{name}", width="stretch", on_click=portal_call,
                                       args=("GET", "/backup/download", {"file": name}))
            elif chosen == "/clients":
                st.caption(T("clients_intro"))
                df = pd.DataFrame(vip_clients_rows())
                for col in ("contract_uzs", "paid_uzs"):
                    df[col] = df[col].astype(int).map(lambda v: f"{v:,}".replace(",", " "))
                heads = (["Talaba ID", "F.I.Sh.", "Fakultet", "Kurs", "Shartnoma №", "Kontrakt (so'm)",
                          "To'langan (so'm)", "To'lov kartasi", "Bank", "Muddat"] if lang == "uz" else
                         ["Student ID", "Full name", "Faculty", "Year", "Contract №", "Contract (UZS)", "Paid (UZS)",
                          "Payment card", "Bank", "Deadline"])
                cols = ["student_id", "full_name", "faculty", "course", "contract_no", "contract_uzs", "paid_uzs",
                        "payment_card", "bank", "due_date"]
                st.dataframe(df[cols].set_axis(heads, axis=1), width="stretch", hide_index=True)
                st.download_button(T("export_csv"), config.CANARY_FILES[VIP_FILE]["content"].encode("utf-8"),
                                   file_name=VIP_FILE, mime="text/csv", type="primary", key="dl_vip",
                                   on_click=portal_call, args=("GET", "/clients/export"))
            else:
                st.caption(T("notes_intro"))
                st.markdown(f"📝 **{IT_NOTES_FILE}** — {T('notes_item')}")
                n1, n2, _ = st.columns([1, 1, 3])
                if n1.button(T("notes_open"), key="open_notes", width="stretch"):
                    portal_call("GET", "/it-notes")
                    st.session_state["notes_open"] = True
                n2.download_button(T("notes_download"), config.CANARY_FILES[IT_NOTES_FILE]["content"].encode("utf-8"),
                                   file_name=IT_NOTES_FILE, mime="text/plain", key="dl_notes", width="stretch",
                                   on_click=portal_call, args=("GET", "/it-notes", {"download": "1"}))
                if st.session_state.get("notes_open"):
                    st.code(config.CANARY_FILES[IT_NOTES_FILE]["content"], language="text", wrap_lines=True)

# ==========================================================================
#  2-BO'LIM. SOC monitoring va tahlil markazi
# ==========================================================================
if not SOC_VIEW:          # oddiy havola: faqat korporativ portal, SOC paneli umuman yuklanmaydi
    st.stop()


def _stage_hits(rows):
    """Bitta sessiya hodisalaridan kill-chain bosqichlarini aniqlaydi: {bosqich: birinchi hodisa}."""
    hits = {}
    for r in rows:                                   # rows vaqt bo'yicha o'sib boradi
        atype, mid, ev = r["attack_type"] or "", r["mitre_id"] or "", r["event_type"]
        payload = r["payload"] or ""
        if 1 not in hits and (atype in RECON_TYPES or mid.startswith("T1595")):
            hits[1] = r
        if 2 not in hits and (mid == "T1078" or (ev == "auth" and payload.endswith("-> OK"))):
            hits[2] = r
        if 3 not in hits and (atype in DISCOVERY_TYPES or
                              (ev == "http" and any(payload.startswith(f"GET {p}") for p in INTERNAL_PATHS))):
            hits[3] = r
        if 4 not in hits and r["is_canary_triggered"]:
            hits[4] = r
    return hits


def _canary_name(payload):
    if "clients/export" in payload:
        return VIP_FILE
    if "it-notes" in payload:
        return IT_NOTES_FILE
    return next((n for n in config.CANARY_FILES if n in payload), "canary")


def _readable_payload(payload):
    text = (payload or "").split(" | UA:")[0]
    try:
        text = urllib.parse.unquote_plus(text)
    except Exception:
        pass
    return text[:220]


def _fmt_time(ts):
    return pd.Timestamp(ts, unit="s", tz="UTC").tz_convert(DISPLAY_TZ).strftime("%H:%M:%S")


STAGE_TAGS = {1: "T1190", 2: "T1078", 3: "Discovery", 4: "T1005 / T1552.001"}


def _feed_frame(rows):
    """Jurnal jadvali: eng yangi hodisa eng yuqorida; vaqt, IP, payload, MITRE va xavf darajasi birinchi."""
    return pd.DataFrame([{
        T("col_time"): pd.Timestamp(r["ts"], unit="s", tz="UTC").tz_convert(DISPLAY_TZ).strftime("%Y-%m-%d %H:%M:%S"),
        T("col_ip"): r["src_ip"],
        T("col_payload"): _readable_payload(r["payload"]),
        T("col_mitre"): r["mitre_id"] or "—",
        T("col_severity"): (r["severity"] or "").upper(),
        T("col_technique"): r["mitre_name"] or "—",
        T("col_proto"): (r["protocol"] or "").upper(),
        T("col_event"): r["event_type"],
    } for r in reversed(rows)])


def _sev_upper_style(value):
    color = SEV_COLORS.get(str(value).lower())
    if not color:
        return ""
    glow = ";box-shadow:0 0 10px #ef4444" if str(value).lower() == "critical" else ""
    return f"background-color:{color};color:#060913;font-weight:800{glow}"


with main_tabs[1]:
    @st.fragment(run_every=3)
    def live_soc():
        db = get_db()
        last = db.fetch("SELECT session_id FROM attack_logs WHERE source='live' AND severity!='info' "
                        "ORDER BY id DESC LIMIT 1")
        rows = []
        if last:
            rows = db.fetch("SELECT * FROM attack_logs WHERE session_id=? ORDER BY id", (last[0]["session_id"],))
        hits = _stage_hits(rows)
        totals = db.fetch("SELECT COUNT(*) AS n, COALESCE(SUM(severity='critical'),0) AS c, "
                          "COALESCE(SUM(is_canary_triggered),0) AS k FROM attack_logs "
                          "WHERE source='live' AND severity!='info'")[0]

        active = bool(hits)
        pill = (f"<span class='pill hit'><i></i>{html.escape(T('soc_status_hit'))}</span>" if active else
                f"<span class='pill ok'><i></i>{html.escape(T('soc_status_ok'))}</span>")
        st.markdown(f"<div class='soc-hero'><div><div class='t'>🛡️ {html.escape(T('app_title'))}</div>"
                    f"<div class='s'>{html.escape(T('app_subtitle'))}</div></div>{pill}</div>",
                    unsafe_allow_html=True)

        k = st.columns(4)
        kpi_card(k[0], T("m_events"), f"{int(totals['n']):,}", T("source_live"))
        k[1].markdown(f"<div class='kpi crit'><div class='l'>{T('m_critical')}</div>"
                      f"<div class='v'>{int(totals['c']):,}</div><div class='s'>severity = CRITICAL</div></div>",
                      unsafe_allow_html=True)
        k[2].markdown(f"<div class='kpi crit'><div class='l'>{T('m_canary')}</div>"
                      f"<div class='v'>{int(totals['k']):,}</div><div class='s'>T1005 · T1552.001</div></div>",
                      unsafe_allow_html=True)
        k[3].markdown(f"<div class='kpi neon'><div class='l'>{T('m_stage')}</div>"
                      f"<div class='v'>{max(hits) if hits else 0} / 4</div><div class='s'>Kill-Chain</div></div>",
                      unsafe_allow_html=True)
        st.write("")

        st.markdown(f"<div class='sec'><span class='neon'>◉</span> {html.escape(T('killchain_title'))}</div>",
                    unsafe_allow_html=True)
        names = [T("kc_stage1"), T("kc_stage2"), T("kc_stage3"), T("kc_stage4")]
        parts = []
        for i, name in enumerate(names, start=1):
            r = hits.get(i)
            tag = html.escape(STAGE_TAGS[i])
            if r:
                if r["mitre_id"]:
                    detail = (f"{html.escape(r['mitre_id'])} &nbsp;·&nbsp; "
                              f"<span class='badge b-crit'>{html.escape((r['severity'] or '').upper())}</span>")
                else:                                     # ichki sahifaga kirish: yo'lni ko'rsatamiz
                    detail = html.escape(_readable_payload(r["payload"]).split(" ")[-1][:40])
                meta = f"⏱ {_fmt_time(r['ts'])} &nbsp;·&nbsp; {detail}"
                parts.append(f"<div class='st hit'><div class='num'><span><span class='dot'></span>{i} · "
                             f"{html.escape(T('kc_active'))}</span><span class='tag'>{tag}</span></div>"
                             f"<div class='name'>{html.escape(name)}</div><div class='meta'>{meta}</div></div>")
            else:
                parts.append(f"<div class='st idle'><div class='num'><span><span class='dot'></span>{i}</span>"
                             f"<span class='tag'>{tag}</span></div><div class='name'>{html.escape(name)}</div>"
                             f"<div class='meta'>{html.escape(T('kc_idle'))}</div></div>")
            if i < 4:
                parts.append(f"<div class='arrow{' on' if r else ''}'>➔</div>")
        st.markdown(f"<div class='kc'>{''.join(parts)}</div>", unsafe_allow_html=True)

        if not rows:
            st.info(T("kc_none"))
            return
        if 4 in hits:
            r = [x for x in rows if x["is_canary_triggered"]][-1]      # eng so'nggi canary signali
            st.markdown(
                f"<div class='crit-banner'><span class='ic'>🚨</span><div>"
                f"{html.escape(T('kc_alert').format(name=_canary_name(r['payload'] or ''), mitre=r['mitre_id'] or ''))}"
                f"<div class='sub'>{html.escape(r['src_ip'])} · {_fmt_time(r['ts'])} · CANARY · CRITICAL</div>"
                f"</div></div>", unsafe_allow_html=True)
        first = rows[0]
        st.caption(f"{T('kc_session')}: {first['src_ip']} · {first['protocol'].upper()} · "
                   f"{_fmt_time(first['ts'])}–{_fmt_time(rows[-1]['ts'])} · {len(rows)} {T('kc_events')}")

        feed = _feed_frame(rows)
        h1, h2, h3 = st.columns([4, 1, 1])
        h1.markdown(f"<div class='sec'><span class='neon'>◉</span> {html.escape(T('live_feed'))}</div>",
                    unsafe_allow_html=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        h2.download_button(T("feed_csv"), csv_safe(feed).to_csv(index=False).encode("utf-8-sig"),
                           f"soc_events_{stamp}.csv", "text/csv", width="stretch", key="feed_csv")
        h3.download_button(T("feed_json"),
                           json.dumps(feed.to_dict(orient="records"), ensure_ascii=False, indent=2).encode("utf-8"),
                           f"soc_events_{stamp}.json", "application/json", width="stretch", key="feed_json")
        st.dataframe(feed.style.map(_sev_upper_style, subset=[T("col_severity")]), width="stretch",
                     hide_index=True, height=min(440, 38 + 35 * len(feed)))

    live_soc()

    @st.fragment(run_every=5)
    def active_response_panel():
        resp = responder_service()
        st.markdown(f"<div class='sec'><span class='neon'>◉</span> 🛡️ {html.escape(T('ar_title'))}</div>",
                    unsafe_allow_html=True)
        st.caption(T("ar_caption"))
        rows = resp.blocklist()
        notes = resp.notifications(50)
        now = time.time()
        trap_n = sum(1 for r in rows if (r["trap_until"] or 0) > now)
        sent_n = sum(1 for n in notes if n["status"] == "yuborildi")
        k = st.columns(4)
        k[0].markdown(f"<div class='kpi crit'><div class='l'>{T('ar_blocked')}</div><div class='v'>{len(rows)}</div>"
                      f"<div class='s'>iptables · nginx</div></div>", unsafe_allow_html=True)
        k[1].markdown(f"<div class='kpi crit'><div class='l'>{T('ar_trap')}</div><div class='v'>{trap_n}</div>"
                      f"<div class='s'>canary → {config.BLOCK_TRAP_TTL_MIN} min</div></div>", unsafe_allow_html=True)
        kpi_card(k[2], T("ar_sent"), f"{sent_n}", "Telegram")
        k[3].markdown(f"<div class='kpi neon'><div class='l'>{T('ar_tg')}</div><div class='v' style='font-size:1.3rem'>"
                      f"{T('ar_tg_on') if resp.telegram_on else T('ar_tg_off')}</div><div class='s'>"
                      f"{'' if resp.telegram_on else T('ar_tg_off_sub')}</div></div>", unsafe_allow_html=True)
        st.write("")
        left, right = st.columns([3, 2], gap="large")
        with left:
            st.markdown(f"**{T('ar_list')}**")
            if not rows:
                st.info(T("ar_none"))
            else:
                df = pd.DataFrame([{T("ar_c_ip"): r["ip"], "MITRE": r["mitre_id"], T("ar_c_reason"): r["reason"],
                                    T("col_severity"): (r["severity"] or "").upper(), T("ar_c_hits"): r["hits"],
                                    T("ar_c_last"): _fmt_time(r["last_ts"]),
                                    T("ar_c_trap"): "⛔" if (r["trap_until"] or 0) > now else "—"} for r in rows])
                st.dataframe(df, width="stretch", hide_index=True, height=min(300, 38 + 35 * len(df)))
            b1, b2, b3 = st.columns([2, 2, 2])
            b1.download_button(T("ar_rules"), resp.firewall_rules().encode("utf-8"), "blocklist_firewall.txt",
                               "text/plain", width="stretch", key="ar_rules_dl")
            if rows:
                ip_sel = b2.selectbox(T("ar_c_ip"), [r["ip"] for r in rows], label_visibility="collapsed",
                                      key="ar_ip_sel")
                if b3.button(T("ar_unblock"), width="stretch", key="ar_unblock_btn"):
                    resp.unblock(ip_sel)
                    st.rerun(scope="fragment")
        with right:
            st.markdown(f"**{T('ar_log')}**")
            st.caption(resp.config_summary())
            if st.button("📨 " + T("ar_test"), key="ar_test_btn"):
                if resp.send_test():
                    st.success(T("ar_test_ok"))
                else:
                    st.warning(T("ar_test_fail") + (f"\n\n**{resp.last_error}**" if resp.last_error else ""))
            if notes:
                st_map = {"yuborildi": T("ar_st_sent"), "xato": T("ar_st_err"), "o'chirilgan": T("ar_st_off")}
                st.dataframe(pd.DataFrame([{T("col_time"): _fmt_time(n["ts"]),
                                            T("ar_c_status"): st_map.get(n["status"], n["status"]),
                                            "MITRE": n["mitre_id"] or "",
                                            T("ar_c_text"): (n["text"] or "").split("\n")[0 if n["status"] == "xato" else 1]
                                            if "\n" in (n["text"] or "") else n["text"]} for n in notes]),
                             width="stretch", hide_index=True, height=min(300, 38 + 35 * len(notes)))

    active_response_panel()

    st.divider()
    st.subheader("📊 " + T("soc_analytics"))
    st.caption(source_opts[source])

    logs, sessions, creds = load_logs(source), load_sessions(source), load_creds(source)
    result = load_eval(source)

    if logs.empty:
        st.info(T("no_data"))
    else:
        alerts = logs[logs["severity"].isin(config.ALERT_SEVERITIES)]
        tabs = st.tabs([T("tab_overview"), T("tab_mitre"), T("tab_compare"), T("tab_method"),
                        T("tab_logs"), T("tab_export")])

        # ------------------------------------------------------------------ Umumiy ko'rinish
        with tabs[0]:
            c = st.columns(5)
            kpi_card(c[0], T("sessions"), f"{len(sessions):,}")
            kpi_card(c[1], T("alerts"), f"{len(alerts):,}",
                     f"critical: {(alerts['severity'] == 'critical').sum():,}")
            kpi_card(c[2], T("canary_hits"), f"{int(logs['is_canary_triggered'].sum()):,}")
            kpi_card(c[3], T("credentials"), f"{len(creds):,}",
                     f"unique: {creds[['username', 'password']].drop_duplicates().shape[0] if not creds.empty else 0}")
            kpi_card(c[4], T("commands"), f"{(logs['event_type'] == 'command').sum():,}")
            st.write("")

            left, right = st.columns([2, 1])
            span = (logs["ts"].max() - logs["ts"].min()) / 3600
            freq = "1h" if span > 12 else ("10min" if span > 2 else "1min")
            tl = logs.groupby([pd.Grouper(key="time", freq=freq), "severity"]).size().reset_index(name="n")
            fig = px.bar(tl, x="time", y="n", color="severity", color_discrete_map=SEV_COLORS,
                         category_orders={"severity": SEV_ORDER}, template=TEMPLATE, title=T("timeline"))
            fig.update_layout(height=360, bargap=0.05, legend_title=None, margin=dict(t=50, b=10))
            left.plotly_chart(fig, width="stretch")

            proto = logs.groupby("protocol").size().reset_index(name="n")
            fig = px.pie(proto, names="protocol", values="n", hole=0.55, template=TEMPLATE,
                         title=T("by_protocol"), color_discrete_sequence=["#4f8cff", "#2fbf71"])
            fig.update_layout(height=360, margin=dict(t=50, b=10))
            right.plotly_chart(fig, width="stretch")

            l2, r2 = st.columns(2)
            sev = logs.groupby(["honeypot_mode", "severity"]).size().reset_index(name="n")
            sev["mode"] = sev["honeypot_mode"].map(MODE_LABEL)
            fig = px.bar(sev, x="severity", y="n", color="mode", barmode="group", template=TEMPLATE,
                         category_orders={"severity": SEV_ORDER}, title=T("by_severity"),
                         color_discrete_map={MODE_LABEL[k]: v for k, v in MODE_COLORS.items()})
            fig.update_layout(height=340, legend_title=None, margin=dict(t=50, b=10))
            l2.plotly_chart(fig, width="stretch")

            top = alerts.groupby("src_ip").size().nlargest(10).reset_index(name="n").sort_values("n")
            fig = px.bar(top, x="n", y="src_ip", orientation="h", template=TEMPLATE, title=T("top_ips"),
                         color_discrete_sequence=["#e5484d"])
            fig.update_layout(height=340, margin=dict(t=50, b=10), yaxis_title=None)
            r2.plotly_chart(fig, width="stretch")

        # ------------------------------------------------------------------ MITRE ATT&CK
        with tabs[1]:
            m = alerts.dropna(subset=["mitre_id"]).copy()
            if m.empty:
                st.info(T("no_data"))
            else:
                m["technique"] = m["mitre_id"] + " · " + m["mitre_id"].map(lambda x: TECHNIQUES.get(x, ("?",))[0])
                m["mode"] = m["honeypot_mode"].map(MODE_LABEL)
                cnt = m.groupby(["technique", "mode"]).size().reset_index(name="n")
                order = cnt.groupby("technique")["n"].sum().sort_values().index.tolist()
                fig = px.bar(cnt, x="n", y="technique", color="mode", orientation="h", barmode="group",
                             template=TEMPLATE, title=T("mitre_techniques"), category_orders={"technique": order},
                             color_discrete_map={MODE_LABEL[k]: v for k, v in MODE_COLORS.items()})
                fig.update_layout(height=max(420, 34 * len(order)), legend_title=None, yaxis_title=None,
                                  margin=dict(t=50, b=10))
                st.plotly_chart(fig, width="stretch")

                a, b = st.columns(2)
                sun = m.groupby(["tactic", "mitre_id"]).size().reset_index(name="n")
                fig = px.sunburst(sun, path=["tactic", "mitre_id"], values="n", template=TEMPLATE,
                                  title=T("mitre_tactics"), color_discrete_sequence=px.colors.qualitative.Bold)
                fig.update_layout(height=480, margin=dict(t=50, b=10))
                a.plotly_chart(fig, width="stretch")

                heat = m.pivot_table(index="mitre_id", columns="mode", values="id", aggfunc="count", fill_value=0)
                fig = px.imshow(heat, text_auto=True, aspect="auto", template=TEMPLATE, title=T("mitre_heatmap"),
                                color_continuous_scale="Blues")
                fig.update_layout(height=480, margin=dict(t=50, b=10), coloraxis_showscale=False)
                b.plotly_chart(fig, width="stretch")

        # ------------------------------------------------------------------ Taqqoslash
        with tabs[2]:
            if not result:
                st.info(T("no_eval"))
            else:
                mt, mh = result["modes"][config.MODE_TRADITIONAL], result["modes"][config.MODE_HYBRID]
                st.caption(f"n = {mt['n_runs']} / {mh['n_runs']} {T('runs')} · {source_opts[source]}")
                cols = st.columns(5)
                spec = [("kpi_mttd", "mttd_ms", "{:,.0f}", False), ("kpi_depth", "interaction_depth", "{:.2f}", True),
                        ("kpi_dsr", "dsr", "pct", True), ("kpi_fpr", "fpr", "pct", False),
                        ("kpi_ei", "effectiveness_index", "{:.1f}", True)]
                for col, (label, key, fmt, higher) in zip(cols, spec):
                    f = (lambda v: f"{100 * v:.1f}%") if fmt == "pct" else (lambda v, f=fmt: f.format(v))
                    delta = mh[key] - mt[key]
                    dtext = (f"{100 * delta:+.1f} pp" if fmt == "pct" else f"{delta:+,.1f}") + " vs Traditional"
                    col.metric(f"{T(label)} — AI-Hybrid", f(mh[key]), dtext,
                               delta_color="normal" if higher else "inverse")
                    col.caption(f"Traditional: {f(mt[key])}")

                a, b = st.columns([1, 1])
                ax_t, ax_h = evaluator.radar_axes(mt), evaluator.radar_axes(mh)
                cats = list(ax_t)
                fig = go.Figure()
                for mode, axes in [(config.MODE_TRADITIONAL, ax_t), (config.MODE_HYBRID, ax_h)]:
                    fig.add_trace(go.Scatterpolar(r=list(axes.values()) + [list(axes.values())[0]],
                                                  theta=cats + [cats[0]], fill="toself", name=MODE_LABEL[mode],
                                                  line_color=MODE_COLORS[mode], opacity=0.75))
                fig.update_layout(template=TEMPLATE, title=T("radar"), height=460,
                                  polar=dict(radialaxis=dict(range=[0, 100])), margin=dict(t=60, b=20))
                a.plotly_chart(fig, width="stretch")

                rows = []
                for key, label, kcount, kn in [("detection_rate", T("kpi_dr"), "detected", "n_attack"),
                                               ("dsr", T("kpi_dsr"), "deceived", "n_interactive"),
                                               ("fpr", T("kpi_fpr"), "false_positives", "n_benign"),
                                               ("canary_detection_rate", T("kpi_canary"), "canary_detected",
                                                "n_canary_runs")]:
                    for mode, kp in [(config.MODE_TRADITIONAL, mt), (config.MODE_HYBRID, mh)]:
                        lo, hi = evaluator.wilson_ci(kp[kcount], kp[kn])
                        v = kp[key]
                        rows.append({"metric": label, "mode": MODE_LABEL[mode], "value": 100 * v,
                                     "err_plus": 100 * (hi - v), "err_minus": 100 * (v - lo)})
                bar_df = pd.DataFrame(rows)
                fig = px.bar(bar_df, x="metric", y="value", color="mode", barmode="group", template=TEMPLATE,
                             error_y="err_plus", error_y_minus="err_minus", title=f"% · {T('ci95')}",
                             color_discrete_map={MODE_LABEL[k]: v for k, v in MODE_COLORS.items()})
                fig.update_layout(height=460, legend_title=None, xaxis_title=None, yaxis_range=[0, 105],
                                  margin=dict(t=60, b=20))
                b.plotly_chart(fig, width="stretch")

                st.subheader(T("kpi_table"))
                kdf = pd.DataFrame(evaluator.kpi_rows(result)).rename(columns={
                    "metric": T("metric"), "traditional": "Traditional", "ai_hybrid": "AI-Hybrid",
                    "better": T("better")})
                st.dataframe(kdf, width="stretch", hide_index=True)

                c1, c2 = st.columns(2)
                sig = [{"KPI": k, "Traditional": round(v["traditional"], 4), "AI-Hybrid": round(v["ai_hybrid"], 4),
                        "stat": round(v["z"], 3), "p-value": f"{v['p_value']:.2e}", "test": v["test"]}
                       for k, v in result["comparison"].items() if "p_value" in v]
                c1.markdown(f"**{T('significance')}**")
                c1.dataframe(pd.DataFrame(sig), width="stretch", hide_index=True)
                paired = result.get("paired") or {}
                if paired.get("n_pairs"):
                    c1.markdown(f"**{T('paired_tests')}** · {paired['n_pairs']} {T('runs')}")
                    prow = [{"KPI": k, T("only_hybrid"): paired[k]["only_hybrid"],
                             T("only_traditional"): paired[k]["only_traditional"],
                             "p-value (McNemar)": f"{paired[k]['p_value']:.2e}"}
                            for k in ("detection_rate", "fpr", "dsr", "canary_detection_rate")]
                    mc = paired["mttd_common_ms"]
                    if mc["n"] >= 2:
                        prow.append({"KPI": f"MTTD, n={mc['n']} (ms)", T("only_hybrid"): round(mc["ai_hybrid"]),
                                     T("only_traditional"): round(mc["traditional"]),
                                     "p-value (McNemar)": f"{mc['p_value']:.2e} (paired t)"})
                    c1.dataframe(pd.DataFrame(prow), width="stretch", hide_index=True)

                ttd = pd.DataFrame([{"mode": MODE_LABEL[mo], "MTTD (ms)": x}
                                    for mo, kp in [(config.MODE_TRADITIONAL, mt), (config.MODE_HYBRID, mh)]
                                    for x in kp["_ttd"]])
                if not ttd.empty:
                    fig = px.box(ttd, x="mode", y="MTTD (ms)", color="mode", template=TEMPLATE, points="outliers",
                                 color_discrete_map={MODE_LABEL[k]: v for k, v in MODE_COLORS.items()})
                    fig.update_layout(height=320, showlegend=False, margin=dict(t=20, b=10), xaxis_title=None)
                    c2.plotly_chart(fig, width="stretch")

                st.subheader(T("scenario_breakdown"))
                sc = pd.DataFrame(result["scenarios"])
                sc["honeypot_mode"] = sc["honeypot_mode"].map(MODE_LABEL)
                for col in ("alert_rate", "deceived_rate", "chain_completion"):
                    sc[col] = (sc[col] * 100).round(1)
                st.dataframe(sc.round(2), width="stretch", hide_index=True)

        # ------------------------------------------------------------------ Metodika
        with tabs[3]:
            st.markdown(f"#### {T('tab_method')}")
            st.markdown(f"- {T('method_intro')}\n- **Traditional:** {T('method_baseline')}\n"
                        f"- **AI-Hybrid:** {T('method_hybrid')}\n- {T('method_attacker')}")
            st.markdown(f"#### {T('formulas')}")
            st.latex(r"\text{Detection Rate} = \frac{TP}{TP + FN} \qquad \text{FPR} = \frac{FP}{FP + TN}")
            st.latex(r"\text{MTTD} = \frac{1}{N_d}\sum_{i=1}^{N_d}\left(t_i^{\,\text{first alert}} - t_i^{\,\text{start}}\right)")
            st.latex(r"\text{Interaction Depth} = \frac{1}{N_a}\sum_{i=1}^{N_a} a_i"
                     r"\qquad a_i = \text{commands} + \text{HTTP requests} + \text{login attempts}")
            st.latex(r"\text{DSR} = \frac{\left|\{\,i \in \text{interactive attacks} : \text{honeypot not identified}\,\}\right|}"
                     r"{\left|\text{interactive attacks}\right|}")
            w = config.EI_WEIGHTS
            st.latex(rf"EI = 100\left({w['detection_rate']}\,DR + {w['deception_success']}\,DSR + "
                     rf"{w['specificity']}\,(1-FPR) + {w['interaction_depth']}\,\min\!\left(1,\tfrac{{D}}{{{config.DEPTH_TARGET}}}\right)"
                     rf" + {w['mttd_score']}\,e^{{-\text{{MTTD}}/{config.MTTD_TAU_MS // 1000}\,\text{{s}}}}\right)")
            st.latex(r"\text{Wilson 95\% CI:}\;\; \frac{\hat p + \frac{z^2}{2n} \pm z\sqrt{\frac{\hat p(1-\hat p)}{n} + "
                     r"\frac{z^2}{4n^2}}}{1 + \frac{z^2}{n}},\quad z = 1.96")
            st.latex(r"z = \frac{\hat p_1 - \hat p_2}{\sqrt{\hat p(1-\hat p)\left(\frac{1}{n_1}+\frac{1}{n_2}\right)}}")
            st.latex(r"\text{McNemar (exact):}\;\; p = 2\sum_{i=0}^{\min(b,c)} \binom{b+c}{i}\, 2^{-(b+c)},"
                     r"\quad b = \text{only AI-Hybrid},\; c = \text{only Traditional}")

        # ------------------------------------------------------------------ Jurnallar
        with tabs[4]:
            f1, f2, f3 = st.columns([1, 1, 2])
            modes_sel = f1.multiselect(T("filter_mode"), config.MODES, default=config.MODES,
                                       format_func=MODE_LABEL.get)
            sev_sel = f2.multiselect(T("filter_severity"), SEV_ORDER, default=["low", "medium", "high", "critical"])
            text = f3.text_input(T("filter_text"))
            view = logs[logs["honeypot_mode"].isin(modes_sel) & logs["severity"].isin(sev_sel)]
            if text:
                view = view[view["payload"].str.contains(text, case=False, na=False, regex=False)]
            st.markdown(f"**{T('logs_title')}** — {len(view):,}")
            st.dataframe(view.sort_values("ts", ascending=False)[
                ["time", "honeypot_mode", "protocol", "src_ip", "event_type", "severity", "mitre_id", "attack_type",
                 "is_canary_triggered", "response_time_ms", "payload"]].head(2000), width="stretch",
                hide_index=True, height=420)

            st.markdown(f"**{T('creds_title')}**")
            if not creds.empty:
                top_creds = creds.groupby(["username", "password", "protocol"]).size().reset_index(name="n") \
                    .sort_values("n", ascending=False).head(30)
                st.dataframe(top_creds, width="stretch", hide_index=True)

        # ------------------------------------------------------------------ Eksport
        with tabs[5]:
            st.markdown(f"#### {T('export_title')}")
            stamp = datetime.now().strftime("%Y%m%d_%H%M")
            e1, e2, e3 = st.columns(3)
            e1.download_button(T("download_logs"),
                               csv_safe(logs.drop(columns=["time"])).to_csv(index=False).encode("utf-8-sig"),
                               f"attack_logs_{stamp}.csv", "text/csv", width="stretch")
            e2.download_button(T("download_sessions"), csv_safe(sessions).to_csv(index=False).encode("utf-8-sig"),
                               f"sessions_{stamp}.csv", "text/csv", width="stretch")
            e3.download_button(T("download_creds"), csv_safe(creds).to_csv(index=False).encode("utf-8-sig"),
                               f"credentials_{stamp}.csv", "text/csv", width="stretch")
            if result:
                e4, e5, _ = st.columns(3)
                e4.download_button(T("download_kpi"),
                                   pd.DataFrame(evaluator.kpi_rows(result)).to_csv(index=False).encode("utf-8-sig"),
                                   f"kpi_comparison_{stamp}.csv", "text/csv", width="stretch")
                e5.download_button(T("download_report"),
                                   json.dumps(evaluator.public_report(result), ensure_ascii=False,
                                              indent=2).encode("utf-8"),
                                   f"evaluation_report_{stamp}.json", "application/json", width="stretch")
