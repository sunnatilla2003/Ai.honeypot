# AI-Adaptive Hybrid Honeypot & Threat Effectiveness Evaluation System

**UZ:** Magistrlik dissertatsiyasi uchun dasturiy loyiha. Unda AI-adaptiv gibrid honeypot yaratilgan va uning samaradorligi an'anaviy honeypot bilan ilmiy taqqoslangan.
**EN:** Master's dissertation software. It builds an AI-adaptive hybrid honeypot and compares its effectiveness with a traditional honeypot.

---

## 1. Tez boshlash / Quick start

```powershell
cd D:\dev\ai-hybrid-honeypot
.\venv\Scripts\Activate.ps1           # virtual muhit (arxivdagi papka nomi: venv)
python main.py benchmark               # 1) offline benchmark: 300 ssenariy x 2 rejim (~1 soniya)
python main.py run                     # 2) 4 ta honeypot server + dashboard
```

Dashboard: **http://localhost:8501** — chap paneldan tilni (UZ/EN) tanlang va **▶ Hujum simulyatsiyasini ishga tushirish** tugmasini bosing.

Yangi kompyuterda o'rnatish:

```powershell
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

| Buyruq / Command | Vazifasi / Purpose |
|---|---|
| `python main.py run` | Honeypotlar + dashboard |
| `python main.py honeypot` | Faqat serverlar |
| `python main.py dashboard` | Faqat dashboard |
| `python main.py benchmark --runs 300 --seed 42` | Offline benchmark (himoya kuni uchun, internet/server kerak emas). Avvalgi benchmark avtomatik almashtiriladi; saqlash uchun `--keep-old` |
| `python main.py simulate --runs 10` | Jonli hujum (serverlar ishlab turishi kerak) |
| `python main.py evaluate --source benchmark` | KPI hisobot → `reports/*.json, *.csv` |
| `python main.py selftest` | 15 ta avtomatik test |
| `python main.py reset` | Bazani tozalash |

Real SSH mijoz bilan sinash: `ssh -p 2222 admin@127.0.0.1` (parol `admin123`), so'ng `sudo -l`, `sudo find . -exec /bin/sh \; -quit`, `cat /srv/backup/prod_db_credentials.env` buyruqlarini yozib ko'ring. Canary signali dashboard'da paydo bo'ladi.

## 2. Arxitektura / Architecture

```
               Hujumchi / Attacker  (yoki simulyator)
                 |                          |
      SSH :2222 (AI-Hybrid)         WEB :8080 (AI-Hybrid)        <- taqqoslash uchun:
      SSH :2223 (Traditional)       WEB :8081 (Traditional)          SSH 2223 / WEB 8081
                 |                          |
        core/ssh_honeypot.py        core/web_honeypot.py   (asyncssh / FastAPI)
                 \__________  ____________/
                            \/
                     core/engine.py  ── analytics/mitre_mapper.py  (MITRE ATT&CK)
                            |        ── core/ai_deception.py      (Ubuntu emulyatori, canary, LLM)
                     core/database.py (SQLite, WAL, thread-safe)
                            |
        analytics/evaluator.py  ──>  dashboard/app.py (Streamlit + Plotly)
```

| Fayl | Vazifasi |
|---|---|
| `config.py` | Portlar, parollar, canary fayllar, LLM, KPI og'irliklari, UZ/EN tarjimalar |
| `core/database.py` | `attack_logs`, `sessions`, `credentials_captured`, `sim_runs` jadvallari |
| `core/ai_deception.py` | Holatli Ubuntu 22.04 terminal (60+ buyruq, pipe, `>`, sudo, find), canary tuzoqlari, OpenAI LLM + offline zaxira |
| `core/engine.py` | Umumiy dvigatel: autentifikatsiya, brute-force chegarasi, buyruq/so'rov tahlili, javob vaqti |
| `core/ssh_honeypot.py` | Haqiqiy SSH protokoli (asyncssh) |
| `core/web_honeypot.py` | FastAPI korporativ portal: login, tracking, zaxira portali, diagnostika |
| `analytics/mitre_mapper.py` | 22 ta MITRE texnikasi: T1110, T1190, T1059.007, T1083, T1059.004, T1548, ... |
| `analytics/evaluator.py` | 5 KPI, Wilson 95% CI, z-test, Welch t-test, juftlangan McNemar testi, ssenariylar jadvali |
| `simulator/attack_generator.py` | 12 ssenariy (8 hujum + 4 zararsiz), 4 bosqichli APT, jonli va offline rejim |
| `dashboard/app.py` | SOC paneli: 6 tab, radar, MITRE, LaTeX, CSV/JSON eksport |
| `tests/test_core.py` | Avtomatik testlar |

## 3. Ikki honeypot farqi / Traditional vs AI-Hybrid

| | Traditional | AI-Hybrid |
|---|---|---|
| Terminal | Statik javoblar lug'ati, holatsiz (`cd` ishlamaydi) | Holatli virtual fayl tizimi, foydalanuvchilar, sudo, pipe, `>` |
| Noma'lum buyruq | `command not found` | LLM (OpenAI, ixtiyoriy) yoki deterministik ishonarli javob |
| Canary fayllar | Yo'q | `prod_db_credentials.env`, `salary_2026.xlsx` → CRITICAL signal |
| Web | Statik login sahifa | Moslashuvchan aldash: SQL xatosi, SQLi bilan "kirish", zaxira portali |
| Aniqlash | Har bir xato login va har bir buyruq = signal; satrlar bo'yicha imzolar | Kontekstli: dekodlash (`%xx`, `&#61;`, `/**/`), brute-force chegarasi (3); buyruq faqat zararli qoidaga mos kelsa signal |

## 4. Baholash metodikasi / Evaluation methodology

* **Juftlangan tajriba (paired design):** bir xil ssenariylar ro'yxati (bir xil `seed`) ikkala honeypot'ga yuboriladi.
* **Ground truth:** simulyator har bir ssenariyning turini (hujum yoki zararsiz) `sim_runs` jadvaliga yozadi. Honeypot buni bilmaydi.
* **Hujumchi modeli:** interaktiv hujumchi honeypot'ni fosh qilish uchun 0–3 ta test o'tkazadi. Testlar 9 ta turdan tanlanadi: holat izchilligi, fayl yozish/o'qish, OS versiyasi, `which python3`, `whoami`, yadro versiyasi, `dpkg -l`, `/proc/uptime`, jarayonlar soni. Oxirgi 3 tasiga emulyator **ataylab moslashtirilmagan**, aks holda natija o'z-o'zini tasdiqlagan bo'lardi. Test o'tmasa, hujumchi chiqib ketadi.
* **Signal (alert):** xavflilik darajasi `low` va undan yuqori bo'lgan hodisa (`info` signal hisoblanmaydi).

| KPI | Formula |
|---|---|
| MTTD (ms) | aniqlangan hujumlar bo'yicha o'rtacha (birinchi signal − hujum boshlanishi) |
| Interaction Depth | hujumdagi o'rtacha harakatlar soni (buyruq + HTTP + login) |
| Deception Success Rate | honeypot'ni sezmagan interaktiv hujumchilar ulushi |
| False Positive Rate | FP / (FP + TN) — signal berilgan zararsiz ssenariylar |
| Effectiveness Index | 100·(0.30·DR + 0.20·DSR + 0.20·(1−FPR) + 0.15·min(1, D/15) + 0.15·e^(−MTTD/60s)) |

Statistika: ulushlar uchun Wilson 95% ishonch oralig'i va ikki ulush z-testi; MTTD va chuqurlik uchun Welch t-testi.
Dizayn juftlangan (bir xil ssenariy ikkala rejimga) bo'lgani uchun qo'shimcha ravishda **aniq McNemar testi** (ulushlar) va ikkala rejim aniqlagan hujumlar ustida **juftlangan MTTD** taqqoslash hisoblanadi.

| KPI (seed 42) | faqat AI-Hybrid | faqat Traditional | McNemar p |
|---|---|---|---|
| Detection | 43 | 12 | 3.3e-05 |
| False positive | 0 | 37 | 1.5e-11 |
| Deception | 36 | 0 | 2.9e-11 |
| Canary | 45 | 0 | 5.7e-14 |

Ikkala tizim ham aniqlagan 158 hujumda MTTD: Traditional 967 ms, AI-Hybrid 2328 ms (juftlangan t, p < 0.001).

## 5. Namunaviy natija / Sample result (`benchmark --runs 300 --seed 42`)

| KPI | Traditional | AI-Hybrid | Yaxshiroq |
|---|---|---|---|
| MTTD (ms) | 1060 | 2076 | Traditional |
| Interaction Depth | 5.32 | 7.20 | AI-Hybrid |
| Deception Success Rate | 27.5% | 67.0% | AI-Hybrid |
| False Positive Rate | 55.2% | 12.6% | AI-Hybrid |
| **Effectiveness Index** | **58.5** | **80.9** | AI-Hybrid |
| Detection Rate | 79.8% | 94.4% | AI-Hybrid |
| Canary detection | 0% | 65.2% | AI-Hybrid |

Barcha farqlar statistik jihatdan ahamiyatli (p < 0.001).

**Natijalarni halol talqin qilish:**
* Traditional MTTD bo'yicha **tezroq**, chunki birinchi xato login'dayoq signal beradi. Buning narxi — juda yuqori FPR (55%).
* AI-Hybrid'ning FPR'i 0 emas. `"union select statement tutorial"` qidirgan dasturchi SQLi deb belgilanadi (kontekstli klassifikatorning cheklovi).
* Tajribali hujumchilarning ~33% i AI-Hybrid'ni fosh qildi (`dpkg -l`, `/proc` testlari). Bu — kelajakdagi ishlar uchun yo'nalish.
* AI-Hybrid'da alohida "oq ro'yxat" yo'q: buyruq faqat zararli qoidaga mos kelsa signal beradi. Simulyatordagi zararsiz buyruqlar (`uptime`, `df -h`, ...) hech bir qoidaga tushmaydi. Simulyatorda bo'lmagan 23 ta odatiy ma'mur buyrug'idan 13 tasiga (`whoami`, `id`, `uname -a`, `crontab -l`, `curl -I`, `scp` ...) gibrid ham signal beradi (8 tasi `low`, 1 tasi `medium`, 4 tasi `high`); an'anaviy esa 23 tasining hammasiga. Shuning uchun 12.6% FPR simulyatordagi zararsiz to'plamga tegishli, real muhitda yuqoriroq bo'lishi kutiladi.
* Benchmark offline deterministik rejimda (LLM o'chiq) o'tkaziladi: raqamlar holatli emulyator, canary va kontekstli klassifikator ta'sirini o'lchaydi; LLM ta'siri alohida o'lchanmagan.
* Bu raqamlar **simulyatsiya** natijasi: simulyator hujumchilarni modellashtiradi, ular haqiqiy hujumchilar emas. Haqiqiy internet trafigi bilan tekshirish uchun honeypot'ni izolyatsiya qilingan VM'da ishga tushirish kerak.
* Jonli rejimdagi kichik tanlama (masalan, 12 ssenariy) statistik ahamiyatga ega bo'lmasligi mumkin. Xulosa uchun benchmark'dan (300+ ssenariy) foydalaning.

## 6. LLM (ixtiyoriy)

```powershell
$env:OPENAI_API_KEY = "sk-..."
$env:LLM_MODEL = "gpt-4o-mini"      # ixtiyoriy
python main.py run
```

Kalit bo'lmasa, tizim offline deterministik rejimda ishlaydi. Benchmark har doim offline ishlaydi, shuning uchun natijalar takrorlanadi.

## 7. Xavfsizlik / Safety

* Standart holatda faqat `127.0.0.1`. Tashqi tarmoqqa (`HONEYPOT_BIND=0.0.0.0`) **faqat izolyatsiya qilingan VM'da** va ruxsat bilan oching.
* Hech bir buyruq haqiqiy tizimda bajarilmaydi — hammasi Python'da taqlid qilinadi.
* Canary fayllardagi parollar va kalitlar soxta (`AKIACANARY...`).
* Simulyator faqat sizning serverlaringizga (127.0.0.1) murojaat qiladi. IP manzillar hujjatlar uchun ajratilgan diapazonlardan olingan (203.0.113.0/24, 198.51.100.0/24, 192.0.2.0/24).
