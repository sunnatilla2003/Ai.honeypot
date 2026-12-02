"""Avtomatik testlar:  python main.py selftest   (yoki: python -m unittest discover tests)"""
import os
import tempfile
import unittest

import config


class _TempDB(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self._old = config.DB_PATH
        config.DB_PATH = os.path.join(self.tmp, "test.db")

    def tearDown(self):
        from core.database import get_db
        get_db().close()
        config.DB_PATH = self._old
        import core.database as d
        d._instance = None


class TestMitreMapper(unittest.TestCase):
    def setUp(self):
        from analytics.mitre_mapper import HybridClassifier, TraditionalSignatures
        self.h, self.t = HybridClassifier(), TraditionalSignatures()

    def ids(self, dets):
        return {d.mitre_id for d in dets}

    def test_web_payloads(self):
        cases = {"1' OR '1'='1": "T1190", "<svg/onload=alert(1)>": "T1059.007",
                 "../../etc/passwd": "T1083", "127.0.0.1;id": "T1059.004"}
        for payload, mid in cases.items():
            self.assertIn(mid, self.ids(self.h.classify_web("GET", "/x", "/x", [payload], {})), payload)

    def test_hybrid_catches_evasion(self):
        for p in ["NX-1 UNION/**/SELECT a,b FROM t--", "<img src=x onerror&#61;alert(1)>",
                  "127.0.0.1${IFS}&&${IFS}id"]:
            self.assertTrue(self.h.classify_web("GET", "/x", "/x", [p], {}), p)

    def test_traditional_misses_evasion(self):
        self.assertFalse(self.t.classify_web("GET", "/x", "/x?q=a", ["<img src=x onerror&#61;alert(1)>"], {}))

    def test_privesc_commands(self):
        self.assertIn("T1548.003", self.ids(self.h.classify_command("sudo find . -exec /bin/sh \\; -quit")))
        self.assertIn("T1548.001", self.ids(self.h.classify_command("chmod u+s /bin/bash")))

    def test_benign_commands_not_flagged_by_hybrid(self):
        for cmd in ["uptime", "df -h", "docker ps", "tail -n 20 /var/log/nginx/access.log"]:
            self.assertEqual(self.h.classify_command(cmd), [], cmd)


class TestShellEmulator(unittest.TestCase):
    def test_stateful_shell_and_canary(self):
        from core.ai_deception import ShellEmulator
        s = ShellEmulator("admin", use_llm=False)
        self.assertEqual(s.run("cd /tmp && pwd").output.strip(), "/tmp")
        self.assertEqual(s.run("echo abc > /tmp/f; cat /tmp/f").output.strip(), "abc")
        self.assertIn("Permission denied", s.run("cat /etc/shadow").output)
        s.run("sudo find . -exec /bin/sh \\; -quit")
        self.assertEqual(s.run("whoami").output.strip(), "root")
        r = s.run("cat /srv/backup/prod_db_credentials.env")
        self.assertIn("DB_PASSWORD", r.output)
        self.assertEqual(r.canary_hits, [("prod_db_credentials.env", "read")])

    def test_static_shell_is_stateless(self):
        from core.ai_deception import StaticShell
        s = StaticShell("admin")
        self.assertNotEqual(s.run("cd /tmp && pwd").output.strip(), "/tmp")


class TestEngine(_TempDB):
    def test_bruteforce_threshold_and_canary(self):
        from core.engine import HoneypotEngine, VirtualClock
        eng = HoneypotEngine(config.MODE_HYBRID, "benchmark", clock=VirtualClock(1_000_000), use_llm=False)
        for pw in ["a", "b", "c"]:
            s = eng.open_session("ssh", "203.0.113.9")
            self.assertFalse(eng.authenticate(s, "admin", pw))
            eng.close_session(s)
        s = eng.open_session("ssh", "203.0.113.9")
        self.assertTrue(eng.authenticate(s, "admin", "admin123"))
        eng.run_command(s, "cat ~/prod_db_credentials.env")
        eng.close_session(s)
        rows = eng.db.fetch("SELECT mitre_id, is_canary_triggered FROM attack_logs WHERE mitre_id IS NOT NULL")
        ids = {r["mitre_id"] for r in rows}
        self.assertTrue({"T1110.001", "T1078", "T1552.001"} <= ids, ids)
        self.assertTrue(any(r["is_canary_triggered"] for r in rows))


class TestEvaluation(_TempDB):
    def test_benchmark_and_kpis(self):
        from analytics import evaluator
        from simulator.attack_generator import run_benchmark
        run_benchmark(runs=60, seed=7)
        res = evaluator.evaluate("benchmark")
        for mode in config.MODES:
            k = res["modes"][mode]
            self.assertEqual(k["n_runs"], 60)
            self.assertTrue(0 <= k["effectiveness_index"] <= 100)
            self.assertTrue(0 <= k["fpr"] <= 1 and 0 <= k["dsr"] <= 1)

    def test_wilson(self):
        from analytics.evaluator import wilson_ci
        lo, hi = wilson_ci(50, 100)
        self.assertAlmostEqual(lo, 0.4038, places=3)
        self.assertAlmostEqual(hi, 0.5962, places=3)

    def test_mcnemar_exact(self):
        from analytics.evaluator import mcnemar_exact
        self.assertEqual(mcnemar_exact(0, 0), 1.0)
        self.assertAlmostEqual(mcnemar_exact(10, 0), 2 / 2 ** 10)        # 0.00195
        self.assertAlmostEqual(mcnemar_exact(5, 5), 1.0)
        self.assertAlmostEqual(mcnemar_exact(8, 2), mcnemar_exact(2, 8))  # simmetrik

    def test_paired_design_and_replace(self):
        """Juftlar soni = ssenariylar soni; benchmark qayta ishga tushsa natija ikki marta sanalmaydi."""
        from analytics import evaluator
        from simulator.attack_generator import run_benchmark
        run_benchmark(runs=40, seed=3)
        run_benchmark(runs=40, seed=3, replace=True)
        self.assertEqual(len(evaluator.list_batches("benchmark")), 1)
        res = evaluator.evaluate("benchmark")
        self.assertEqual(res["paired"]["n_pairs"], 40)
        for k in ("detection_rate", "fpr", "dsr", "canary_detection_rate"):
            self.assertTrue(0.0 <= res["paired"][k]["p_value"] <= 1.0, k)


class TestRobustness(_TempDB):
    def test_web_sessions_are_pruned(self):
        from core import web_honeypot
        from core.engine import HoneypotEngine, VirtualClock
        clock = VirtualClock(1_000_000)
        portal = web_honeypot.WebPortal(HoneypotEngine(config.MODE_HYBRID, "benchmark", clock=clock,
                                                      use_llm=False))
        for i in range(web_honeypot.PRUNE_EVERY):          # cookie'siz bot: har so'rov — yangi sessiya
            portal.get_session(None, f"203.0.113.{i % 250}", "bot")
            clock.advance(config.WEB_SESSION_IDLE_SEC + 1)
        self.assertLess(len(portal.sessions), 5)

    def test_llm_rate_limit(self):
        from core import ai_deception
        llm = ai_deception.LLMResponder(api_key="test-key", base_url="http://127.0.0.1:9")
        llm._recent = [ai_deception.time.monotonic()] * ai_deception.LLM_MAX_CALLS_PER_MIN
        self.assertIsNone(llm.respond("neofetch", "admin", "/home/admin"))
        self.assertEqual(llm.calls, 0)                       # chegara: tarmoqqa umuman chiqilmadi

    def test_vfs_file_size_is_capped(self):
        from core.ai_deception import MAX_FILE_BYTES, ShellEmulator
        s = ShellEmulator("admin", use_llm=False)
        big = "A" * 4000
        for _ in range(400):
            s.run(f"echo {big} >> /tmp/fill")
        self.assertLessEqual(len(s.fs.nodes["/tmp/fill"]["c"]), MAX_FILE_BYTES)


class TestActiveResponse(_TempDB):
    """Avtomatik javob: IP bloklash va Telegram (tarmoqsiz, soxta yuboruvchi bilan)."""

    def _setup(self):
        from core.database import get_db
        from core.engine import HoneypotEngine
        from core.response import ActiveResponse
        from core.web_honeypot import WebPortal
        sent = []
        resp = ActiveResponse(get_db(), "tok", "42", sender=lambda tok, chat, text: sent.append(text) or True)
        resp.notify = lambda text, ip="", mitre="", summary=None: resp._deliver(text, ip, mitre, summary)  # sinxron
        engine = HoneypotEngine(config.MODE_HYBRID, "live", use_llm=False, responder=resp)
        return engine, WebPortal(engine), resp, sent

    def test_brute_force_blocks_ip_and_alerts_once(self):
        engine, _, resp, sent = self._setup()
        s = engine.open_session("web", "203.0.113.7", "x")
        for _ in range(5):
            engine.authenticate(s, "admin", "wrong")
        ips = [r["ip"] for r in resp.blocklist()]
        self.assertIn("203.0.113.7", ips)
        self.assertEqual(sum("T1110" in t for t in sent), 1)            # takroriy xabar yuborilmadi
        msg = next(t for t in sent if "T1110" in t)
        for part in ("XAKER HUJUMI", "203.0.113.7", "<code>admin</code>", "<code>wrong</code>", "IP manzil"):
            self.assertIn(part, msg)
        self.assertFalse(resp.is_trap_blocked("203.0.113.7"))           # tuzoq kuzatishda davom etadi

    def test_canary_closes_trap_for_ip(self):
        engine, portal, resp, sent = self._setup()
        s = engine.open_session("web", "203.0.113.8", "x")
        s.auth_success = True
        portal.handle(s, "GET", "/it-notes", {}, {}, "", {})           # o'qish: kuzatish davom etadi
        self.assertFalse(resp.is_trap_blocked("203.0.113.8"))
        portal.handle(s, "GET", "/clients/export", {}, {}, "", {})     # yuklab olish: eshik yopiladi
        self.assertTrue(resp.is_trap_blocked("203.0.113.8"))
        code, _, body, _ = portal.handle(s, "GET", "/portal", {}, {}, "", {})
        self.assertEqual(code, 403)
        self.assertTrue(any("(403)" in t for t in sent))
        resp.unblock("203.0.113.8")
        self.assertFalse(resp.is_trap_blocked("203.0.113.8"))

    def test_benchmark_source_is_untouched(self):
        from core.database import get_db
        from core.engine import HoneypotEngine
        from core.response import ActiveResponse
        resp = ActiveResponse(get_db(), sender=lambda *a: True)
        engine = HoneypotEngine(config.MODE_HYBRID, "benchmark", use_llm=False, responder=resp)
        s = engine.open_session("web", "198.51.100.9", "x")
        for _ in range(5):
            engine.authenticate(s, "admin", "wrong")
        self.assertEqual(resp.blocklist(), [])

    def test_without_telegram_nothing_is_sent_but_logged(self):
        from core.database import get_db
        from core.response import ActiveResponse
        resp = ActiveResponse(get_db())
        self.assertFalse(resp.telegram_on)
        resp.handle({"source": "live", "severity": "critical", "src_ip": "192.0.2.1", "mitre_id": "T1005",
                     "mitre_name": "Data from Local System", "payload": "GET /clients/export", "ts": 0,
                     "is_canary_triggered": True})
        self.assertEqual(resp.notifications()[0]["status"], "o'chirilgan")
        self.assertIn("iptables -A INPUT -s 192.0.2.1 -j DROP", resp.firewall_rules())


class TestTelegramErrors(unittest.TestCase):
    def test_explain_chat_not_found(self):
        import io
        import urllib.error
        from core.response import ActiveResponse
        e = urllib.error.HTTPError("u", 400, "Bad Request", {}, io.BytesIO(b'{"ok":false,"description":"Bad Request: chat not found"}'))
        self.assertIn("CHAT_ID", ActiveResponse.explain(e))
        e = urllib.error.HTTPError("u", 401, "Unauthorized", {}, io.BytesIO(b'{"ok":false,"description":"Unauthorized"}'))
        self.assertIn("TOKEN", ActiveResponse.explain(e))
        e = urllib.error.HTTPError("u", 403, "Forbidden", {}, io.BytesIO(b'{"ok":false,"description":"Forbidden: bot can\'t initiate conversation with a user"}'))
        self.assertIn("Start", ActiveResponse.explain(e))


class TestTelegramRecipients(_TempDB):
    def test_several_chat_ids_each_get_message(self):
        from core.database import get_db
        from core.response import ActiveResponse
        got = []
        resp = ActiveResponse(get_db(), "tok", "111, 222;-1003", sender=lambda tok, chat, text: got.append(chat) or True)
        self.assertEqual(resp.chat_ids, ["111", "222", "-1003"])
        self.assertTrue(resp.send_test())
        self.assertEqual(got, ["111", "222", "-1003"])
        self.assertIn("3 ta qabul qiluvchi", resp.notifications()[0]["text"])


if __name__ == "__main__":
    unittest.main()
