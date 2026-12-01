"""
core/engine.py — honeypot "miyasi": SSH va Web tuzoqlar shu yerga murojaat qiladi.

Har bir hodisa uchun:
  1) aldash qatlami javob tayyorlaydi (ShellEmulator / StaticShell),
  2) klassifikator MITRE texnikasini aniqlaydi,
  3) bazaga yoziladi: vaqt, xavflilik, canary, javob vaqti (response_time_ms).

Dvigatel tarmoqqa bog'liq emas — shuning uchun benchmark (offline) ham, jonli serverlar ham
AYNAN bir xil kodni ishlatadi. Bu ilmiy taqqoslashning halolligini ta'minlaydi.
"""
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field

import config
from analytics.mitre_mapper import Detection, canary_detection, get_classifier
from core.ai_deception import LLMResponder, ShellResult, create_shell
from core.database import get_db


class RealClock:
    def now(self):
        return time.time()


class VirtualClock:
    """Benchmark uchun virtual vaqt: hujumchining "o'ylash vaqti" soniyalarda simulyatsiya qilinadi."""

    def __init__(self, start):
        self.t = float(start)

    def now(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds


@dataclass
class HoneypotSession:
    session_id: str
    mode: str
    source: str
    protocol: str
    src_ip: str
    start_ts: float
    client_info: str = ""
    username: str = None
    auth_success: bool = False
    shell: object = None
    command_count: int = 0
    max_severity: str = "info"
    first_alert_ts: float = None
    extra: dict = field(default_factory=dict)


class HoneypotEngine:
    def __init__(self, mode, source="live", db=None, clock=None, llm=None, use_llm=True, responder=None):
        self.mode = mode
        self.source = source
        self.db = db or get_db()
        self.clock = clock or RealClock()
        self.classifier = get_classifier(mode)
        self.use_llm = use_llm and mode == config.MODE_HYBRID
        self.llm = llm if llm is not None else (LLMResponder() if self.use_llm else None)
        self._failures = defaultdict(deque)       # (protocol, ip, login) -> xato vaqtlari
        self._lock = threading.Lock()
        self.responder = responder                # avtomatik javob (Telegram + IP bloklash), faqat jonli

    @property
    def is_hybrid(self):
        return self.mode == config.MODE_HYBRID

    # ------------------------------------------------------------------ sessiya
    def open_session(self, protocol, src_ip, client_info=""):
        s = HoneypotSession(uuid.uuid4().hex[:16], self.mode, self.source, protocol, src_ip,
                            self.clock.now(), client_info)
        self.db.create_session({"session_id": s.session_id, "honeypot_mode": self.mode,
                                "source": self.source, "protocol": protocol, "src_ip": src_ip,
                                "client_info": client_info, "start_ts": s.start_ts})
        return s

    def close_session(self, s):
        end = self.clock.now()
        self.db.update_session(s.session_id, end_ts=end, duration_sec=round(end - s.start_ts, 3),
                               command_count=s.command_count, auth_success=int(s.auth_success),
                               username=s.username, max_severity=s.max_severity,
                               first_alert_ts=s.first_alert_ts)

    # ------------------------------------------------------------------ jurnal
    def _log(self, s, event_type, payload, det=None, preview="", t0=None):
        ts = self.clock.now()
        elapsed = (time.perf_counter() - t0) * 1000 if t0 else 0.0
        event = {
            "ts": ts, "session_id": s.session_id, "honeypot_mode": self.mode, "source": self.source,
            "protocol": s.protocol, "src_ip": s.src_ip, "event_type": event_type, "payload": payload,
            "response_preview": preview, "attack_type": det.attack_type if det else None,
            "mitre_id": det.mitre_id if det else None, "mitre_name": det.mitre_name if det else None,
            "tactic": det.tactic if det else None, "severity": det.severity if det else "info",
            "is_canary_triggered": det.is_canary if det else False,
            "response_time_ms": round(elapsed, 4),
        }
        self.db.log_event(event)
        if self.responder is not None and det is not None:
            try:
                self.responder.handle(event, det)
            except Exception:                       # javob moduli xatosi honeypot ishini to'xtatmasin
                pass
        if det:
            if config.SEVERITY_ORDER[det.severity] > config.SEVERITY_ORDER[s.max_severity]:
                s.max_severity = det.severity
            if det.severity in config.ALERT_SEVERITIES and s.first_alert_ts is None:
                s.first_alert_ts = ts

    def _log_all(self, s, event_type, payload, detections, preview, t0):
        if not detections:
            self._log(s, event_type, payload, None, preview, t0)
        for d in detections:
            self._log(s, event_type, payload, d, preview, t0)

    # ------------------------------------------------------------------ autentifikatsiya
    def authenticate(self, s, username, password):
        t0 = time.perf_counter()
        accepted = (username, password) in (config.ACCEPTED_CREDENTIALS if s.protocol == "ssh"
                                            else config.WEB_ACCEPTED_CREDENTIALS)
        now = self.clock.now()
        self.db.log_credential({"ts": now, "session_id": s.session_id, "honeypot_mode": self.mode,
                                "source": self.source, "protocol": s.protocol, "src_ip": s.src_ip,
                                "username": username, "password": password, "success": accepted})
        s.username = username
        payload = f"login {username}:{password} -> {'OK' if accepted else 'FAIL'}"
        key = (s.protocol, s.src_ip, username)
        dets = []
        with self._lock:
            window = self._failures[key]
            while window and now - window[0] > config.BRUTE_FORCE_WINDOW_SEC:
                window.popleft()
            prior_failures = len(window)
            if not accepted:
                window.append(now)

        if not self.is_hybrid:
            # An'anaviy: har bir xato login — darhol signal
            if not accepted:
                dets.append(Detection("T1110", "brute_force", "medium", "failed login"))
        else:
            if not accepted:
                n = prior_failures + 1
                if n == config.BRUTE_FORCE_THRESHOLD:
                    dets.append(Detection("T1110.001", "brute_force", "high",
                                          f"{n} failed logins in {config.BRUTE_FORCE_WINDOW_SEC}s"))
                elif n > config.BRUTE_FORCE_THRESHOLD:
                    dets.append(Detection("T1110.001", "brute_force", "medium", f"{n} failed logins"))
            elif prior_failures >= config.BRUTE_FORCE_THRESHOLD:
                dets.append(Detection("T1078", "valid_account", "critical",
                                      f"successful login after {prior_failures} failures"))
            if accepted:
                with self._lock:
                    self._failures.pop(key, None)

        if accepted:
            s.auth_success = True
            if s.protocol == "ssh":
                role = config.ACCEPTED_CREDENTIALS[(username, password)]
                s.shell = create_shell(self.mode, role, llm=self.llm, use_llm=self.use_llm)
        self._log_all(s, "auth", payload, dets, "accepted" if accepted else "denied", t0)
        return accepted

    # ------------------------------------------------------------------ SSH buyruqlari
    def run_command(self, s, line):
        t0 = time.perf_counter()
        if s.shell is None:
            return ShellResult("Permission denied\n", exit_code=1)
        result = s.shell.run(line)
        s.command_count += 1
        if not line.strip():
            return result
        dets = list(self.classifier.classify_command(line))
        if self.is_hybrid:
            for name, action in result.canary_hits:
                d = canary_detection(name, action)
                if action == "exfiltrate":
                    d = Detection("T1048", "canary_exfiltration", "critical",
                                  f"canary exfiltration: {name}", is_canary=True)
                dets.append(d)
        self._log_all(s, "command", line, sorted(dets, key=lambda d: -d.rank),
                      result.output[:300], t0)
        return result

    # ------------------------------------------------------------------ Web so'rovlar
    def analyze_web(self, s, method, path, raw_url, values, headers, preview="", t0=None):
        t0 = t0 or time.perf_counter()
        s.command_count += 1
        dets = self.classifier.classify_web(method, path, raw_url, values, headers)
        payload = f"{method} {raw_url}" + (f" | {' & '.join(map(str, values))}" if values else "") + \
                  f" | UA: {headers.get('user-agent', '-')}"
        self._log_all(s, "http", payload, dets, preview, t0)
        self.touch_session(s)
        return dets

    def record_canary(self, s, canary_name, action, payload):
        t0 = time.perf_counter()
        self._log(s, "canary", payload, canary_detection(canary_name, action), "canary served", t0)
        self.touch_session(s)

    def touch_session(self, s):
        """Web sessiyalar ochiq qoladi — har so'rovdan keyin davomiylikni yangilaymiz."""
        now = self.clock.now()
        self.db.update_session(s.session_id, end_ts=now, duration_sec=round(now - s.start_ts, 3),
                               command_count=s.command_count, auth_success=int(s.auth_success),
                               username=s.username, max_severity=s.max_severity,
                               first_alert_ts=s.first_alert_ts)
