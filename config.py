"""
config.py — loyihaning barcha sozlamalari bitta joyda.
All project settings in one place (ports, credentials, canary files, LLM, UI texts).
"""
import os

# --------------------------------------------------------------------------
# Yo'llar / Paths
# --------------------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
REPORT_DIR = os.path.join(BASE_DIR, "reports")
DB_PATH = os.environ.get("HONEYPOT_DB", os.path.join(DATA_DIR, "honeypot.db"))
SSH_HOST_KEY = os.path.join(DATA_DIR, "ssh_host_ed25519_key")

# --------------------------------------------------------------------------
# Tarmoq / Network
# XAVFSIZLIK: standart holatda faqat shu kompyuter (127.0.0.1).
# SECURITY: by default only localhost. Use 0.0.0.0 ONLY on an isolated VM.
# --------------------------------------------------------------------------
BIND_HOST = os.environ.get("HONEYPOT_BIND", "127.0.0.1")

MODE_HYBRID = "ai_hybrid"
MODE_TRADITIONAL = "traditional"
MODES = [MODE_TRADITIONAL, MODE_HYBRID]

# Asosiy (AI-Hybrid) portlar — spetsifikatsiya bo'yicha
PORTS = {"ssh": 2222, "web": 8080}
# Taqqoslash uchun an'anaviy (Traditional) honeypot portlari
TRADITIONAL_PORTS = {"ssh": 2223, "web": 8081}
DASHBOARD_PORT = 8501


def ports_for(mode):
    return PORTS if mode == MODE_HYBRID else TRADITIONAL_PORTS


# --------------------------------------------------------------------------
# Server va tashkilot identifikatori / Server & organization identity
# --------------------------------------------------------------------------
SERVER_HOSTNAME = "au-fin-db01"
COMPANY_NAME = "Alvora Universiteti"
SSH_BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"

# Sensor qabul qiladigan (ataylab zaif) login/parollar.
# (login, parol) -> foydalanuvchi turi
ACCEPTED_CREDENTIALS = {
    ("root", "root"): "root",
    ("root", "toor"): "root",
    ("root", "123456"): "root",
    ("admin", "admin123"): "admin",
    ("admin", "admin"): "admin",
    ("ubuntu", "ubuntu"): "ubuntu",
    ("deploy", "Deploy@2026"): "deploy",   # xodim hisobi (zararsiz ssenariy)
}
WEB_ACCEPTED_CREDENTIALS = {("admin", "admin123"), ("bosh.hisobchi", "Alvora2026!")}

# --------------------------------------------------------------------------
# Canary (tuzoq) fayllar — ularga tegilsa darhol CRITICAL signal
# Canary tripwire files — any access raises a CRITICAL alert
#
# Yangi fayllar benchmark ssenariylari murojaat qilmaydigan kataloglarda
# (/srv/finance, /opt/it-docs) joylashgan: 300 ssenariyli tajriba natijalari o'zgarmaydi.
# Ichidagi parol, kalit va karta rekvizitlari hech qanday real tizim yoki hisobga ulanmagan.
# --------------------------------------------------------------------------
_STUDENT_PAYMENTS_CSV = (
    "student_id,full_name,faculty,course,contract_no,contract_uzs,paid_uzs,payment_card,bank,due_date\n"
    "AU-2402,Rahimov D.,Axborot texnologiyalari,3,AU-K-2026-0141,18400000,11400000,8600 **** **** 1903,"
    "Agrobank,2026-12-15\n"
    "AU-2819,Usmonova M.,Iqtisodiyot,2,AU-K-2026-0157,16200000,5670000,9860 **** **** 8820,Xalq banki,"
    "2026-12-15\n"
    "AU-2905,Karimov A.,Kiberxavfsizlik,4,AU-K-2026-0163,19800000,19800000,4169 **** **** 2275,"
    "Kapitalbank,2026-09-15\n"
    "AU-3017,Nazarov S.,Pedagogika,1,AU-K-2026-0178,14500000,7250000,5440 **** **** 6631,Hamkorbank,"
    "2027-01-15\n"
    "AU-3122,Abdullayeva R.,Moliya va buxgalteriya,2,AU-K-2026-0184,16900000,0,8600 **** **** 1188,"
    "Ipoteka bank,2026-12-15\n"
    "AU-3240,Sobirova N.,Xorijiy filologiya,3,AU-K-2026-0192,15700000,15700000,9860 **** **** 5096,"
    "Agrobank,2026-09-15\n"
)

_IT_ADMIN_NOTES = (
    "ALVORA UNIVERSITETI — IT BO'LIMI / ICHKI ESLATMA\n"
    "Owner: it-infra@alvora.uz      Last edit: 2026-11-26 18:42\n"
    "------------------------------------------------------------\n"
    "1) Buxgalteriya DB serveri au-fin-db01 (10.20.0.11)\n"
    "   SSH port moved 22 -> 2222 after the October scan wave.\n"
    "   Temporary admin access until the IAM migration is finished:\n"
    "       login: admin\n"
    "       password: admin123\n"
    "   TODO: rotate before 2026-12-01 (ticket IT-3381).\n"
    "\n"
    "2) Backup server au-bkp-01 (10.20.0.15)\n"
    "   Nightly dumps: /srv/backup  (cron 02:30, user 'backup')\n"
    "   DB credentials file kept next to the dumps: prod_db_credentials.env\n"
    "\n"
    "3) Moliya ulashmasi: /srv/finance (talabalar kontrakti, to'lov kartalari)\n"
    "   Access only via Buxgalteriya boshqaruv paneli -> Talabalar to'lovlari.\n"
    "\n"
    "4) Backup schedule (au-bkp-01, 10.20.0.15)\n"
    "   Job                    When            Target                         Retention\n"
    "   pg_dump alvora_finance daily 02:30     /srv/backup/db/                14 days\n"
    "   /srv/finance rsync     daily 03:15     au-bkp-01:/vault/finance/      30 days\n"
    "   full VM snapshot       Sun   04:00     au-bkp-01:/vault/snapshots/    8 weeks\n"
    "   offsite copy (S3)      1st of month    s3://au-archive-jzx/           12 months\n"
    "   Restore test: every 2nd Friday, owner: infra on-call.\n"
)

# --------------------------------------------------------------------------
# Talabalar kontrakt reestri (portal "Kontrakt holatini tekshirish") / Student contract registry
# --------------------------------------------------------------------------
STUDENTS = {
    "AU-2402": {"name": "Rahimov D.", "faculty": {"uz": "Axborot texnologiyalari", "en": "Information Technology"},
                "course": 3, "group": "AT-321", "contract": 18_400_000, "paid": 11_400_000, "due": "2026-12-15"},
    "AU-2819": {"name": "Usmonova M.", "faculty": {"uz": "Iqtisodiyot", "en": "Economics"},
                "course": 2, "group": "IQ-214", "contract": 16_200_000, "paid": 5_670_000, "due": "2026-12-15"},
    "AU-2905": {"name": "Karimov A.", "faculty": {"uz": "Kiberxavfsizlik", "en": "Cybersecurity"},
                "course": 4, "group": "KX-401", "contract": 19_800_000, "paid": 19_800_000, "due": "2026-09-15"},
}

CANARY_FILES = {
    "prod_db_credentials.env": {
        "paths": ["/home/admin/prod_db_credentials.env", "/srv/backup/prod_db_credentials.env"],
        "mitre_id": "T1552.001",
        "content": (
            "# Production PostgreSQL — DO NOT COMMIT\n"
            "DB_HOST=10.20.0.15\nDB_PORT=5432\nDB_NAME=alvora_finance\n"
            "DB_USER=nx_app\nDB_PASSWORD=Pg!Nx_Prod_2026#7731\n"
            "AWS_ACCESS_KEY_ID=AKIA4NXR7Q2LOGS6T01M\n"
            "AWS_SECRET_ACCESS_KEY=q7Rz2VwKp9Lm4Tx8Bn3Hc6Yd1Fg5Js0Ae2Ui7Ko4\n"
        ),
    },
    "salary_2026.xlsx": {
        "paths": ["/root/salary_2026.xlsx", "/srv/backup/salary_2026.xlsx"],
        "mitre_id": "T1005",
        "content": "PK\x03\x04[binary xlsx data: salary_2026 — 214 employees]\n",
    },
    "student_payments_cards_2026.csv": {
        "paths": ["/srv/finance/student_payments_cards_2026.csv"],
        "mitre_id": "T1005",
        "content": _STUDENT_PAYMENTS_CSV,
    },
    "it_admin_secret_notes.txt": {
        "paths": ["/opt/it-docs/it_admin_secret_notes.txt"],
        "mitre_id": "T1552.001",
        "content": _IT_ADMIN_NOTES,
    },
}

# --------------------------------------------------------------------------
# Aniqlash chegaralari / Detection thresholds
# --------------------------------------------------------------------------
BRUTE_FORCE_THRESHOLD = 3        # (IP, login) bo'yicha xato urinishlar
BRUTE_FORCE_WINDOW_SEC = 300
CREDENTIAL_STUFFING_USERS = 4    # bitta IP dan turli loginlar soni
WEB_SESSION_IDLE_SEC = 600
ALERT_SEVERITIES = ("low", "medium", "high", "critical")   # "info" signal hisoblanmaydi
SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# --------------------------------------------------------------------------
# LLM (ixtiyoriy) / optional LLM — kalit bo'lmasa offline deterministik rejim
# --------------------------------------------------------------------------
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "")

# Yashirin SOC bo'limining maxfiy kaliti (Streamlit Cloud: Settings -> Secrets da SOC_ACCESS_KEY = "..." bilan almashtiring)
SOC_ACCESS_KEY = os.environ.get("SOC_ACCESS_KEY", "alvora-soc-2026")

# --------------------------------------------------------------------------
# Avtomatik javob / Active response: Telegram ogohlantirishi va IP bloklash (faqat jonli rejim)
# --------------------------------------------------------------------------
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")
SOC_PUBLIC_URL = os.environ.get("SOC_PUBLIC_URL", "")
TELEGRAM_TIMEOUT_SEC = 6
ALERT_DEDUP_SEC = 600            # bitta IP + MITRE texnikasi uchun 10 daqiqada bitta xabar
BLOCK_TRAP_TTL_MIN = 10          # canary yuklab olingach tuzoq portal IP ni shuncha daqiqa yopadi
LLM_BASE_URL = os.environ.get("LLM_BASE_URL", "https://api.openai.com/v1")
LLM_MODEL = os.environ.get("LLM_MODEL", "gpt-4o-mini")
LLM_TIMEOUT_SEC = 8
LLM_MAX_OUTPUT_CHARS = 2000

# --------------------------------------------------------------------------
# Samaradorlik indeksi og'irliklari / Effectiveness Index weights (sum = 1)
# --------------------------------------------------------------------------
EI_WEIGHTS = {
    "detection_rate": 0.30,
    "deception_success": 0.20,
    "specificity": 0.20,       # 1 - FPR
    "interaction_depth": 0.15,
    "mttd_score": 0.15,
}
DEPTH_TARGET = 15          # shuncha harakat = 100% chuqurlik
MTTD_TAU_MS = 60_000       # MTTD balli: exp(-MTTD / tau)

# --------------------------------------------------------------------------
# Interfeys tarjimalari / UI translations (UZ / EN)
# --------------------------------------------------------------------------
TRANSLATIONS = {
    "uz": {
        "app_title": "SOC Xavfsizlik va Tahdidlar Monitoringi",
        "app_subtitle": "Alvora Universiteti — Xavfsizlik operatsiyalari markazi  ·  "
                        "AI-Adaptiv Gibrid Honeypot sensorlari asosida",
        "language": "Til",
        "data_source": "Ma'lumot manbai",
        "source_all": "Hammasi",
        "source_live": "Jonli (live)",
        "source_benchmark": "Benchmark (boshqariladigan tajriba)",
        "controls": "Boshqaruv",
        "run_live_sim": "▶ Avtomatik hujum ssenariylarini yuborish",
        "live_runs": "Ssenariylar soni (har bir rejim uchun)",
        "seed_benchmark": "Benchmark ma'lumotlarini yaratish",
        "benchmark_runs": "Benchmark ssenariylari soni",
        "reset_db": "Bazani tozalash",
        "confirm_reset": "Ha, barcha ma'lumotlarni o'chirish",
        "refresh": "Yangilash",
        "servers_down": "SSH/HTTP sensorlari ishlamayapti. Ularni terminalda ishga tushiring: python main.py run",
        "sim_running": "Ssenariylar yuborilmoqda...",
        "sim_done": "Ssenariylar yakunlandi",
        "bench_done": "Benchmark ma'lumotlari yaratildi",
        "reset_done": "Baza tozalandi",
        "server_status": "Sensorlar holati",
        "online": "ishlayapti",
        "offline": "o'chiq",
        "tab_overview": "Umumiy ko'rinish",
        "tab_mitre": "MITRE ATT&CK",
        "tab_compare": "Taqqoslash",
        "tab_method": "Metodika",
        "tab_logs": "Jurnallar",
        "tab_export": "Eksport",
        "sessions": "Sessiyalar",
        "alerts": "Signallar",
        "canary_hits": "Canary ishlashi",
        "credentials": "Ushlangan parollar",
        "commands": "Buyruqlar",
        "timeline": "Hodisalar vaqt bo'yicha",
        "by_severity": "Xavflilik darajasi bo'yicha",
        "by_protocol": "Protokol bo'yicha",
        "top_ips": "Eng faol manbalar (IP)",
        "mitre_techniques": "MITRE texnikalari bo'yicha signallar",
        "mitre_tactics": "Taktika → Texnika",
        "mitre_heatmap": "Texnika × Honeypot rejimi",
        "kpi_table": "5 asosiy KPI: Traditional vs AI-Hybrid",
        "radar": "Radar taqqoslash (normallashtirilgan, 0–100)",
        "kpi_mttd": "MTTD (ms)",
        "kpi_depth": "O'zaro ta'sir chuqurligi",
        "kpi_dsr": "Aldash muvaffaqiyati (%)",
        "kpi_fpr": "Yolg'on signal (FPR, %)",
        "kpi_ei": "Samaradorlik indeksi (0–100)",
        "kpi_dr": "Aniqlash darajasi (%)",
        "kpi_canary": "Canary aniqlash (%)",
        "metric": "Ko'rsatkich",
        "better": "Yaxshiroq",
        "significance": "Statistik ahamiyatlilik (ikki ulush z-testi)",
        "paired_tests": "Juftlangan testlar (McNemar)",
        "only_hybrid": "Faqat AI-Hybrid",
        "only_traditional": "Faqat Traditional",
        "scenario_breakdown": "Ssenariylar bo'yicha natija",
        "no_data": "Ma'lumot yo'q. Chap paneldan benchmark yarating yoki korporativ portalda harakat qiling.",
        "no_eval": "Baholash uchun benchmark yoki jonli ssenariylar ma'lumotlari kerak.",
        "logs_title": "Hujum jurnali",
        "filter_mode": "Rejim",
        "filter_severity": "Xavflilik",
        "filter_text": "Matn bo'yicha qidirish",
        "creds_title": "Ushlangan login/parollar",
        "export_title": "Ma'lumotlarni yuklab olish",
        "download_logs": "Hujum jurnali (CSV)",
        "download_sessions": "Sessiyalar (CSV)",
        "download_creds": "Parollar (CSV)",
        "download_kpi": "KPI jadvali (CSV)",
        "download_report": "To'liq hisobot (JSON)",
        "method_intro": "Baholash metodikasi: bir xil hujum ssenariylari ikkala honeypot'ga yuboriladi, "
                        "hujum generatori har bir ssenariyning haqiqiy turini (ground truth) yozib boradi.",
        "method_baseline": "Traditional (an'anaviy) honeypot: statik javoblar, holatsiz terminal, "
                           "canary fayllar yo'q, har bir xato login va har bir buyruq — signal, "
                           "imzolar bir marta URL-dekodlangan matnda, harf sezgir holda tekshiriladi.",
        "method_hybrid": "AI-Hybrid honeypot: holatli Ubuntu 22.04 emulyatori, canary tuzoq fayllar, "
                         "LLM (yoki offline deterministik) javoblar, kontekstli MITRE klassifikatori "
                         "(3 bosqichli dekodlash, brute-force chegarasi; buyruq faqat zararli qoidaga mos "
                         "kelsa signal beradi, oddiy ma'muriy buyruqlar standart holatda signal emas). "
                         "Benchmark offline deterministik rejimda o'tkaziladi (LLM o'chiq).",
        "method_attacker": "Hujumchi modeli: interaktiv hujumchi honeypot'ni aniqlash testlarini o'tkazadi "
                           "(holat izchilligi, fayl yozish/o'qish, keng tarqalgan dasturlar, OS versiyasi). "
                           "Test muvaffaqiyatsiz bo'lsa — hujumchi chiqib ketadi.",
        "formulas": "Formulalar",
        "mode_traditional": "Traditional",
        "mode_ai_hybrid": "AI-Hybrid",
        "llm_status": "LLM holati",
        "llm_on": "OpenAI API ulangan",
        "llm_off": "Offline deterministik rejim",
        "ci95": "95% ishonch oralig'i",
        "runs": "ssenariy",
        "recent_events": "So'nggi hodisalar (har 5 soniyada yangilanadi)",
        # ---- Bosh bo'limlar
        "tab_portal": "🎓 Alvora Universiteti — Moliya Portali",
        "tab_soc": "🛡️ SOC Xavfsizlik va Tahdidlar Monitoringi",
        "soc_login_title": "Kiberxavfsizlik bo'limi — xizmat kirishi",
        "soc_login_sub": "Bu bo'lim faqat SOC xodimlari uchun. Maxfiy kirish kalitingizni kiriting.",
        "soc_key": "Maxfiy kalit",
        "soc_enter": "Kirish",
        "soc_bad": "Kalit noto'g'ri. Qolgan urinishlar: {left}",
        "soc_locked": "Juda ko'p xato urinish. {sec} soniyadan keyin qayta urinib ko'ring.",
        "soc_logout": "SOC bo'limidan chiqish",
        "sensor_portal": "Korporativ portal sensori",
        "ext_sensors": "SSH/HTTP sensorlari",
        # ---- Korporativ portal
        "portal_brand": "Alvora Universiteti",
        "portal_tagline": "Moliya va buxgalteriya bo'limi · Talabalar to'lov portali",
        "portal_nav": "Bosh sahifa  ·  Kontrakt holati  ·  To'lov rekvizitlari  ·  Stipendiya  ·  Xodimlar kirishi",
        "portal_hero": "Kontrakt to'lovlari — tez, shaffof va onlayn",
        "portal_hero_text": "Talaba ID raqamingiz orqali kontrakt summasi, to'langan qism va qarzdorlikni "
                            "real vaqtda tekshiring. Savollar bo'yicha: buxgalteriya, 2-bino, 104-xona.",
        "portal_stat1": "Talabalar",
        "portal_stat2": "Fakultetlar",
        "portal_stat3": "To'lov intizomi",
        "track_title": "🎓 Kontrakt holatini tekshirish",
        "track_label": "Talaba ID",
        "track_placeholder": "Masalan: AU-2402, AU-2819, AU-2905",
        "track_button": "Tekshirish",
        "track_empty": "Talaba ID raqamini kiriting.",
        "track_found": "Yuk **{tid}** — yo'lda. Joriy joylashuv: Toshkent markaziy terminali. "
                       "Taxminiy yetkazish: 2 kun.",
        "track_route": "Yo'nalish: Toshkent → Olmaota  ·  Transport: NX-TR-118  ·  Og'irligi: 18,4 t",
        "db_error": "Ma'lumotlar bazasi xatosi",
        "track_notfound": "**{tid}** ID raqamli talaba topilmadi. Raqamni tekshirib, qayta urinib ko'ring.",
        "stu_name": "Talaba",
        "stu_faculty": "Fakultet",
        "stu_course": "Kurs / guruh",
        "stu_contract": "Kontrakt summasi",
        "stu_paid": "To'langan",
        "stu_debt": "Qarzdorlik",
        "stu_due": "To'lov muddati",
        "stu_ok": "To'liq to'langan",
        "stu_part": "Qisman to'langan",
        "stu_low": "Qarzdor",
        "sum": "so'm",
        "login_title": "🔐 Buxgalteriya xodimlari uchun kirish",
        "login_user": "Login",
        "login_pass": "Parol",
        "login_button": "Kirish",
        "login_failed": "Login yoki parol noto'g'ri.",
        "login_note": "Faqat vakolatli xodimlar uchun. Barcha harakatlar qayd etiladi.",
        "ops_title": "Buxgalteriya boshqaruv paneli",
        "ops_welcome": "Tizimga kirildi: **{user}**  ·  Rol: Bosh hisobchi",
        "logout": "Chiqish",
        "ops_sec_backup": "💾 Zaxira nusxalar (Backup Manager)",
        "ops_sec_clients": "💳 Talabalar to'lovlari va kontraktlar",
        "ops_sec_notes": "📝 IT Bo'limi Eslatmalari",
        "backup_intro": "Tungi zaxira nusxalar · au-bkp-01:/srv/backup",
        "col_file": "Fayl",
        "col_size": "Hajmi",
        "col_created": "Yaratilgan",
        "download": "Yuklab olish",
        "clients_intro": "2026-2027 o'quv yili: talabalar kontraktlari va to'lov kartalari",
        "export_csv": "⬇ Eksport (CSV)",
        "notes_intro": "IT bo'limining ichki texnik eslatmalari",
        "notes_item": "IT eslatmasi — SSH port, zaxira server, vaqtinchalik kirish (26.11.2026)",
        "notes_open": "Eslatmani ochish",
        "notes_download": "Faylni yuklab olish",
        "file_ready": "Fayl tayyor: {name}",
        # ---- SOC: jonli kuzatuv
        "killchain_title": "Real-vaqt Hujum Zanjiri — Live Kill-Chain Monitor",
        "kc_stage1": "Tashqi razvedka / SQL Probe",
        "kc_stage2": "Ruxsatsiz autentifikatsiya",
        "kc_stage3": "Ichki resurslarni ko'zdan kechirish",
        "kc_stage4": "Maxfiy faylga murojaat / CANARY ALERT",
        "kc_idle": "faol emas",
        "kc_active": "FAOL",
        "feed_csv": "⬇ Jurnal (CSV)",
        "feed_json": "⬇ Jurnal (JSON)",
        "soc_status_ok": "Tahdid aniqlanmagan",
        "soc_status_hit": "Faol hujum kuzatilmoqda",
        "m_events": "Hodisalar",
        "m_critical": "Kritik",
        "m_canary": "Canary signallari",
        "m_stage": "Zanjir bosqichi",
        "kc_waiting": "kuzatilmoqda",
        "kc_session": "Kuzatilayotgan manba",
        "kc_events": "ta hodisa",
        "ar_title": "Avtomatik javob: Telegram ogohlantirishi va IP bloklash",
        "ar_caption": "HIGH yoki CRITICAL hujumda IP qora ro'yxatga qo'shiladi va xodimga Telegram xabari yuboriladi. "
                      "Tuzoq hujumchini oxirigacha kuzatadi; canary fayli yuklab olingach, tuzoq ham IP ni vaqtincha yopadi.",
        "ar_blocked": "Bloklangan IP",
        "ar_trap": "Tuzoqda yopiq",
        "ar_sent": "Telegram xabarlari",
        "ar_tg": "Telegram holati",
        "ar_tg_on": "Ulangan",
        "ar_tg_off": "Ulanmagan",
        "ar_tg_off_sub": "Secrets: TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID",
        "ar_list": "Qora ro'yxat (haqiqiy serverlar uchun)",
        "ar_none": "Hozircha bloklangan IP yo'q.",
        "ar_rules": "Firewall qoidalari (.txt)",
        "ar_unblock": "Blokdan chiqarish",
        "ar_test": "Telegram test xabari",
        "ar_test_ok": "Test xabari yuborildi.",
        "ar_test_fail": "Xabar yuborilmadi: Telegram sozlanmagan yoki tarmoq yo'q.",
        "ar_log": "Ogohlantirishlar jurnali",
        "ar_c_ip": "IP manzil", "ar_c_reason": "Sabab", "ar_c_hits": "Hodisalar", "ar_c_last": "Oxirgi hodisa",
        "ar_c_trap": "Tuzoqda yopiq", "ar_c_status": "Holat", "ar_c_text": "Xabar",
        "ar_st_sent": "yuborildi", "ar_st_err": "xato", "ar_st_off": "Telegram o'chiq",
        "blocked_title": "403 — Kirish taqiqlandi",
        "download_denied": "faylni yuklab olish uchun ruxsat yo'q.",
        "blocked_text": "Sizning IP manzilingiz xavfsizlik siyosati bo'yicha bloklandi. Universitet axborot xavfsizligi "
                        "bo'limiga murojaat qiling.",
        "kc_none": "Hozircha faol hujum qayd etilmagan. Sensorlar kuzatuv rejimida.",
        "kc_alert": "KRITIK: maxfiy faylga murojaat qilindi — {name} ({mitre})",
        "live_feed": "Jonli hodisalar oqimi (har 3 soniyada yangilanadi)",
        "col_time": "Vaqt",
        "col_ip": "Manba IP",
        "col_proto": "Protokol",
        "col_event": "Hodisa",
        "col_payload": "Kiritilgan ma'lumot (payload)",
        "col_mitre": "MITRE",
        "col_technique": "Texnika",
        "col_severity": "Xavf darajasi",
        "soc_analytics": "Tahlil va baholash",
        "reset_live": "Jonli kuzatuvni tozalash",
        "reset_live_done": "Jonli hodisalar tozalandi",
    },
    "en": {
        "app_title": "SOC Security & Threat Monitoring",
        "app_subtitle": "Alvora University — Security Operations Center  ·  "
                        "powered by AI-Adaptive Hybrid Honeypot sensors",
        "language": "Language",
        "data_source": "Data source",
        "source_all": "All",
        "source_live": "Live",
        "source_benchmark": "Benchmark (controlled experiment)",
        "controls": "Controls",
        "run_live_sim": "▶ Send automated attack scenarios",
        "live_runs": "Scenarios per honeypot mode",
        "seed_benchmark": "Generate benchmark data",
        "benchmark_runs": "Benchmark scenarios",
        "reset_db": "Clear database",
        "confirm_reset": "Yes, delete all data",
        "refresh": "Refresh",
        "servers_down": "SSH/HTTP sensors are not running. Start them in a terminal: python main.py run",
        "sim_running": "Sending scenarios...",
        "sim_done": "Scenarios completed",
        "bench_done": "Benchmark data generated",
        "reset_done": "Database cleared",
        "server_status": "Sensor status",
        "online": "online",
        "offline": "offline",
        "tab_overview": "Overview",
        "tab_mitre": "MITRE ATT&CK",
        "tab_compare": "Comparison",
        "tab_method": "Methodology",
        "tab_logs": "Logs",
        "tab_export": "Export",
        "sessions": "Sessions",
        "alerts": "Alerts",
        "canary_hits": "Canary triggers",
        "credentials": "Captured credentials",
        "commands": "Commands",
        "timeline": "Events over time",
        "by_severity": "By severity",
        "by_protocol": "By protocol",
        "top_ips": "Most active sources (IP)",
        "mitre_techniques": "Alerts by MITRE technique",
        "mitre_tactics": "Tactic → Technique",
        "mitre_heatmap": "Technique × Honeypot mode",
        "kpi_table": "5 core KPIs: Traditional vs AI-Hybrid",
        "radar": "Radar comparison (normalised, 0–100)",
        "kpi_mttd": "MTTD (ms)",
        "kpi_depth": "Interaction depth",
        "kpi_dsr": "Deception success rate (%)",
        "kpi_fpr": "False positive rate (%)",
        "kpi_ei": "Effectiveness index (0–100)",
        "kpi_dr": "Detection rate (%)",
        "kpi_canary": "Canary detection (%)",
        "metric": "Metric",
        "better": "Better",
        "significance": "Statistical significance (two-proportion z-test)",
        "paired_tests": "Paired tests (McNemar)",
        "only_hybrid": "Only AI-Hybrid",
        "only_traditional": "Only Traditional",
        "scenario_breakdown": "Results by scenario",
        "no_data": "No data yet. Generate benchmark data from the sidebar or interact with the corporate portal.",
        "no_eval": "Evaluation needs benchmark or live scenario data.",
        "logs_title": "Attack log",
        "filter_mode": "Mode",
        "filter_severity": "Severity",
        "filter_text": "Search text",
        "creds_title": "Captured usernames/passwords",
        "export_title": "Download data",
        "download_logs": "Attack log (CSV)",
        "download_sessions": "Sessions (CSV)",
        "download_creds": "Credentials (CSV)",
        "download_kpi": "KPI table (CSV)",
        "download_report": "Full report (JSON)",
        "method_intro": "Evaluation method: identical attack scenarios are sent to both honeypots; "
                        "the attack generator records the ground-truth type of every scenario.",
        "method_baseline": "Traditional honeypot: static responses, stateless shell, no canary files, "
                           "every failed login and every command is an alert, signatures are matched "
                           "case-sensitively against the URL decoded once.",
        "method_hybrid": "AI-Hybrid honeypot: stateful Ubuntu 22.04 emulator, canary tripwire files, "
                         "LLM (or offline deterministic) responses, context-aware MITRE classifier "
                         "(3-pass decoding, brute-force threshold; a command alerts only if it matches a "
                         "malicious rule, routine admin commands are not alerts by default). "
                         "The benchmark runs in offline deterministic mode (LLM off).",
        "method_attacker": "Attacker model: an interactive attacker runs honeypot-fingerprinting checks "
                           "(state consistency, file write/read, common binaries, OS version). "
                           "If a check fails, the attacker leaves.",
        "formulas": "Formulas",
        "mode_traditional": "Traditional",
        "mode_ai_hybrid": "AI-Hybrid",
        "llm_status": "LLM status",
        "llm_on": "OpenAI API connected",
        "llm_off": "Offline deterministic mode",
        "ci95": "95% confidence interval",
        "runs": "scenarios",
        "recent_events": "Recent events (refreshes every 5 seconds)",
        # ---- Main sections
        "tab_portal": "🎓 Alvora University — Finance Portal",
        "tab_soc": "🛡️ SOC Security & Threat Monitoring",
        "soc_login_title": "Cybersecurity Office — staff access",
        "soc_login_sub": "This section is for SOC staff only. Enter your secret access key.",
        "soc_key": "Secret key",
        "soc_enter": "Sign in",
        "soc_bad": "Wrong key. Attempts left: {left}",
        "soc_locked": "Too many failed attempts. Try again in {sec} seconds.",
        "soc_logout": "Leave SOC section",
        "sensor_portal": "Corporate portal sensor",
        "ext_sensors": "SSH/HTTP sensors",
        # ---- Corporate portal
        "portal_brand": "Alvora University",
        "portal_tagline": "Finance & Accounting Office · Student Payments Portal",
        "portal_nav": "Home  ·  Contract status  ·  Payment details  ·  Scholarships  ·  Staff sign-in",
        "portal_hero": "Tuition payments — fast, transparent and online",
        "portal_hero_text": "Check your contract amount, paid part and outstanding balance in real time with "
                            "your student ID. Questions: Accounting office, building 2, room 104.",
        "portal_stat1": "Students",
        "portal_stat2": "Faculties",
        "portal_stat3": "Payment rate",
        "track_title": "🎓 Contract status lookup",
        "track_label": "Student ID",
        "track_placeholder": "e.g. AU-2402, AU-2819, AU-2905",
        "track_button": "Check",
        "track_empty": "Enter a student ID.",
        "track_found": "Shipment **{tid}** — in transit. Current location: Tashkent central terminal. "
                       "Estimated delivery: 2 days.",
        "track_route": "Route: Tashkent → Almaty  ·  Vehicle: NX-TR-118  ·  Weight: 18.4 t",
        "db_error": "Database error",
        "track_notfound": "Student **{tid}** was not found. Check the ID and try again.",
        "stu_name": "Student",
        "stu_faculty": "Faculty",
        "stu_course": "Year / group",
        "stu_contract": "Contract amount",
        "stu_paid": "Paid",
        "stu_debt": "Outstanding",
        "stu_due": "Payment deadline",
        "stu_ok": "Fully paid",
        "stu_part": "Partially paid",
        "stu_low": "In debt",
        "sum": "UZS",
        "login_title": "🔐 Accounting staff sign-in",
        "login_user": "Username",
        "login_pass": "Password",
        "login_button": "Sign in",
        "login_failed": "Invalid username or password.",
        "login_note": "Authorized personnel only. All activity is monitored.",
        "ops_title": "Accounting Control Panel",
        "ops_welcome": "Signed in as **{user}**  ·  Role: Chief Accountant",
        "logout": "Sign out",
        "ops_sec_backup": "💾 Backups (Backup Manager)",
        "ops_sec_clients": "💳 Student Payments & Contracts",
        "ops_sec_notes": "📝 IT Department Notes",
        "backup_intro": "Nightly backups · au-bkp-01:/srv/backup",
        "col_file": "File",
        "col_size": "Size",
        "col_created": "Created",
        "download": "Download",
        "clients_intro": "Academic year 2026-2027: student contracts and payment cards",
        "export_csv": "⬇ Export (CSV)",
        "notes_intro": "Internal technical notes of the IT department",
        "notes_item": "Infra note — SSH port, backup server, temporary access (26.11.2026)",
        "notes_open": "Open note",
        "notes_download": "Download file",
        "file_ready": "File ready: {name}",
        # ---- SOC: live tracking
        "killchain_title": "Live Kill-Chain Monitor",
        "kc_stage1": "External recon / SQL Probe",
        "kc_stage2": "Unauthorized authentication",
        "kc_stage3": "Internal resource discovery",
        "kc_stage4": "Sensitive file access / CANARY ALERT",
        "kc_idle": "idle",
        "kc_active": "ACTIVE",
        "feed_csv": "⬇ Log (CSV)",
        "feed_json": "⬇ Log (JSON)",
        "soc_status_ok": "No active threat",
        "soc_status_hit": "Active attack in progress",
        "m_events": "Events",
        "m_critical": "Critical",
        "m_canary": "Canary alerts",
        "m_stage": "Kill-chain stage",
        "kc_waiting": "watching",
        "kc_session": "Tracked source",
        "kc_events": "events",
        "ar_title": "Active response: Telegram alerts and IP blocking",
        "ar_caption": "On a HIGH or CRITICAL attack the IP is blocklisted and a Telegram message is sent to the officer. "
                      "The trap keeps observing the attacker; once a canary file is downloaded, the trap also closes for that IP.",
        "ar_blocked": "Blocked IPs",
        "ar_trap": "Closed in trap",
        "ar_sent": "Telegram messages",
        "ar_tg": "Telegram status",
        "ar_tg_on": "Connected",
        "ar_tg_off": "Not connected",
        "ar_tg_off_sub": "Secrets: TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID",
        "ar_list": "Blocklist (for the real servers)",
        "ar_none": "No blocked IPs yet.",
        "ar_rules": "Firewall rules (.txt)",
        "ar_unblock": "Unblock",
        "ar_test": "Telegram test message",
        "ar_test_ok": "Test message sent.",
        "ar_test_fail": "Not sent: Telegram is not configured or there is no network.",
        "ar_log": "Alert log",
        "ar_c_ip": "IP address", "ar_c_reason": "Reason", "ar_c_hits": "Events", "ar_c_last": "Last event",
        "ar_c_trap": "Closed in trap", "ar_c_status": "Status", "ar_c_text": "Message",
        "ar_st_sent": "sent", "ar_st_err": "error", "ar_st_off": "Telegram off",
        "blocked_title": "403 — Access denied",
        "download_denied": "you are not allowed to download this file.",
        "blocked_text": "Your IP address has been blocked by the security policy. Please contact the university "
                        "information security office.",
        "kc_none": "No active attack recorded yet. Sensors are in monitoring mode.",
        "kc_alert": "CRITICAL: sensitive file accessed — {name} ({mitre})",
        "live_feed": "Live event stream (refreshes every 3 seconds)",
        "col_time": "Time",
        "col_ip": "Source IP",
        "col_proto": "Protocol",
        "col_event": "Event",
        "col_payload": "Payload",
        "col_mitre": "MITRE",
        "col_technique": "Technique",
        "col_severity": "Severity",
        "soc_analytics": "Analytics & evaluation",
        "reset_live": "Clear live tracking",
        "reset_live_done": "Live events cleared",
    },
}


def t(key, lang="uz"):
    """Tarjima: t('alerts', 'en') -> 'Alerts'."""
    return TRANSLATIONS.get(lang, TRANSLATIONS["en"]).get(key, key)
