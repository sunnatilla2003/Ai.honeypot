"""
main.py — AI-Adaptive Hybrid Honeypot: asosiy ishga tushirgich.

  python main.py run                 — 4 ta honeypot server + Streamlit dashboard (hammasi birga)
  python main.py honeypot            — faqat honeypot serverlar (SSH 2222/2223, Web 8080/8081)
  python main.py dashboard           — faqat dashboard (http://localhost:8501)
  python main.py benchmark --runs 300 --seed 42   — offline benchmark (himoya uchun, tarmoqsiz)
  python main.py simulate --runs 10  — jonli hujum simulyatsiyasi (serverlar ishlab turishi kerak)
  python main.py evaluate --source benchmark      — KPI hisobot + CSV/JSON eksport
  python main.py reset               — bazani tozalash
  python main.py selftest            — avtomatik testlar
"""
import argparse
import asyncio
import contextlib
import os
import subprocess
import sys

import config

try:
    sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)
except Exception:
    pass


# --------------------------------------------------------------------------
#  Honeypot serverlar
# --------------------------------------------------------------------------
async def serve_honeypots():
    import uvicorn

    from core.database import get_db
    from core.engine import HoneypotEngine
    from core.response import ActiveResponse
    from core.ssh_honeypot import start_ssh_server
    from core.web_honeypot import create_app

    class QuietServer(uvicorn.Server):
        """Bir nechta uvicorn serverni bitta asyncio tsiklida ishlatish uchun (signal ushlamaydi)."""

        @contextlib.contextmanager
        def capture_signals(self):
            yield

        def install_signal_handlers(self):
            pass

    db = get_db()
    responder = ActiveResponse(db, config.TELEGRAM_BOT_TOKEN, config.TELEGRAM_CHAT_ID, config.SOC_PUBLIC_URL)
    web_servers, ssh_servers = [], []
    for mode in config.MODES:
        engine = HoneypotEngine(mode, source="live", db=db,
                                responder=responder if mode == config.MODE_HYBRID else None)
        ports = config.ports_for(mode)
        ssh_servers.append(await start_ssh_server(engine))
        web_servers.append(QuietServer(uvicorn.Config(
            create_app(engine), host=config.BIND_HOST, port=ports["web"], log_level="warning",
            server_header=False, date_header=False, lifespan="off", access_log=False)))
        llm = "OpenAI LLM" if (engine.llm and engine.llm.enabled) else "offline deterministic"
        print(f"  [{mode:11}] SSH -> {config.BIND_HOST}:{ports['ssh']}   "
              f"WEB -> http://{config.BIND_HOST}:{ports['web']}"
              + (f"   ({llm})" if mode == config.MODE_HYBRID else ""))
    print(f"  Avtomatik javob: IP bloklash yoqilgan, Telegram — "
          f"{'ulangan' if responder.telegram_on else 'o‘chirilgan (TELEGRAM_BOT_TOKEN/CHAT_ID yo‘q)'}")
    print("\n  Sinab ko'rish:  ssh -p 2222 admin@127.0.0.1   (parol: admin123)")
    print("  To'xtatish: Ctrl+C\n")
    try:
        await asyncio.gather(*(s.serve() for s in web_servers))
    finally:
        for s in ssh_servers:
            s.close()


def start_dashboard(block=True):
    cmd = [sys.executable, "-m", "streamlit", "run", os.path.join(config.BASE_DIR, "dashboard", "app.py"),
           "--server.port", str(config.DASHBOARD_PORT), "--server.headless", "true",
           "--browser.gatherUsageStats", "false"]
    print(f"  Dashboard: http://localhost:{config.DASHBOARD_PORT}")
    proc = subprocess.Popen(cmd, cwd=config.BASE_DIR, env=os.environ.copy())
    if block:
        try:
            proc.wait()
        except KeyboardInterrupt:
            proc.terminate()
    return proc


# --------------------------------------------------------------------------
#  Buyruqlar
# --------------------------------------------------------------------------
def cmd_run(args):
    print("\n=== AI-Adaptive Hybrid Honeypot ishga tushmoqda ===\n")
    dash = None if args.no_dashboard else start_dashboard(block=False)
    try:
        asyncio.run(serve_honeypots())
    except KeyboardInterrupt:
        print("\nTo'xtatildi.")
    finally:
        if dash:
            dash.terminate()


def cmd_honeypot(args):
    try:
        asyncio.run(serve_honeypots())
    except KeyboardInterrupt:
        print("\nTo'xtatildi.")


def cmd_dashboard(args):
    start_dashboard(block=True)


def _progress(p):
    bar = "#" * int(p * 40)
    print(f"\r  [{bar:<40}] {p:5.1%}", end="", flush=True)


def cmd_benchmark(args):
    from analytics import evaluator
    from simulator.attack_generator import run_benchmark
    print(f"Offline benchmark: {args.runs} ssenariy x 2 rejim (seed={args.seed})")
    batch = run_benchmark(runs=args.runs, seed=args.seed, days=args.days, progress=_progress,
                          replace=not args.keep_old)
    print(f"\n  Batch: {batch}")
    result = evaluator.evaluate("benchmark", batch_id=batch)
    evaluator.print_report(result)
    print("  Eksport:", *evaluator.export_report(result))


def cmd_simulate(args):
    from analytics import evaluator
    from simulator.attack_generator import run_live
    print(f"Jonli simulyatsiya: {args.runs} ssenariy x 2 rejim")
    try:
        batch = run_live(runs=args.runs, seed=args.seed, progress=_progress)
    except RuntimeError as e:
        print(f"XATO: {e}")
        return
    print(f"\n  Batch: {batch}")
    result = evaluator.evaluate("live", batch_id=batch)
    evaluator.print_report(result)


def cmd_evaluate(args):
    from analytics import evaluator
    batch = None
    if args.source == "benchmark" and not args.all_batches:
        batches = evaluator.list_batches("benchmark")
        if len(batches) > 1:
            batch = batches[0]["batch_id"]
            print(f"  Eslatma: bazada {len(batches)} ta benchmark bor, eng so'nggisi baholanadi ({batch}). "
                  "Hammasini birga baholash: --all-batches")
    result = evaluator.evaluate(args.source, batch_id=batch)
    evaluator.print_report(result)
    if result:
        print("  Eksport:", *evaluator.export_report(result))


def cmd_reset(args):
    from core.database import get_db
    get_db().reset()
    print("Baza tozalandi.")


def cmd_selftest(args):
    import unittest
    suite = unittest.defaultTestLoader.discover(os.path.join(config.BASE_DIR, "tests"),
                                                top_level_dir=config.BASE_DIR)
    ok = unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful()
    sys.exit(0 if ok else 1)


def main():
    p = argparse.ArgumentParser(description="AI-Adaptive Hybrid Honeypot & Threat Effectiveness Evaluation")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="honeypotlar + dashboard")
    r.add_argument("--no-dashboard", action="store_true")
    r.set_defaults(func=cmd_run)
    sub.add_parser("honeypot", help="faqat honeypot serverlar").set_defaults(func=cmd_honeypot)
    sub.add_parser("dashboard", help="faqat dashboard").set_defaults(func=cmd_dashboard)

    b = sub.add_parser("benchmark", help="offline benchmark ma'lumotlari")
    b.add_argument("--runs", type=int, default=300)
    b.add_argument("--seed", type=int, default=42)
    b.add_argument("--days", type=float, default=1.0, help="virtual vaqt oralig'i (kun)")
    b.add_argument("--keep-old", action="store_true",
                   help="avvalgi benchmark yozuvlarini o'chirmasdan saqlash (standart: o'chiriladi)")
    b.set_defaults(func=cmd_benchmark)

    s = sub.add_parser("simulate", help="jonli hujum simulyatsiyasi")
    s.add_argument("--runs", type=int, default=10)
    s.add_argument("--seed", type=int, default=None)
    s.set_defaults(func=cmd_simulate)

    e = sub.add_parser("evaluate", help="KPI hisobot")
    e.add_argument("--source", choices=["benchmark", "live", "all"], default="benchmark")
    e.add_argument("--all-batches", action="store_true",
                   help="bir nechta benchmark bo'lsa, hammasini birga baholash")
    e.set_defaults(func=cmd_evaluate)

    sub.add_parser("reset", help="bazani tozalash").set_defaults(func=cmd_reset)
    sub.add_parser("selftest", help="testlar").set_defaults(func=cmd_selftest)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
