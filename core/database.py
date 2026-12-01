"""
core/database.py — oqimlar uchun xavfsiz (thread-safe) SQLite menejeri.

Jadvallar / Tables:
  attack_logs           — har bir hodisa: buyruq, so'rov, login, canary (MITRE ID, xavflilik, javob vaqti)
  sessions              — har bir ulanish: davomiylik, buyruqlar soni, honeypot rejimi
  credentials_captured  — ushlangan login/parollar
  sim_runs              — simulyator yozgan "haqiqiy javob" (ground truth) — baholash uchun
  blocked_ips           — avtomatik javob: qora ro'yxatdagi IP manzillar
  notifications         — avtomatik javob: Telegram xabarlari jurnali
"""
import os
import sqlite3
import threading
import time

import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    session_id     TEXT PRIMARY KEY,
    honeypot_mode  TEXT NOT NULL,
    source         TEXT NOT NULL,          -- live | benchmark
    protocol       TEXT NOT NULL,          -- ssh | web
    src_ip         TEXT,
    username       TEXT,
    client_info    TEXT,
    start_ts       REAL NOT NULL,
    end_ts         REAL,
    duration_sec   REAL DEFAULT 0,
    command_count  INTEGER DEFAULT 0,
    auth_success   INTEGER DEFAULT 0,
    max_severity   TEXT DEFAULT 'info',
    first_alert_ts REAL
);
CREATE TABLE IF NOT EXISTS attack_logs (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    ts                  REAL NOT NULL,
    session_id          TEXT,
    honeypot_mode       TEXT NOT NULL,
    source              TEXT NOT NULL,
    protocol            TEXT NOT NULL,
    src_ip              TEXT,
    event_type          TEXT,              -- auth | command | http | canary
    payload             TEXT,
    response_preview    TEXT,
    attack_type         TEXT,
    mitre_id            TEXT,
    mitre_name          TEXT,
    tactic              TEXT,
    severity            TEXT DEFAULT 'info',
    is_canary_triggered INTEGER DEFAULT 0,
    response_time_ms    REAL
);
CREATE TABLE IF NOT EXISTS credentials_captured (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            REAL NOT NULL,
    session_id    TEXT,
    honeypot_mode TEXT,
    source        TEXT,
    protocol      TEXT,
    src_ip        TEXT,
    username      TEXT,
    password      TEXT,
    success       INTEGER
);
CREATE TABLE IF NOT EXISTS sim_runs (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_id            TEXT,
    source              TEXT,
    honeypot_mode       TEXT,
    scenario            TEXT,
    is_attack           INTEGER,
    has_canary_stage    INTEGER,
    interactive         INTEGER,
    src_ip              TEXT,
    start_ts            REAL,
    end_ts              REAL,
    stages_total        INTEGER,
    stages_completed    INTEGER,
    actions             INTEGER,
    attacker_detected_honeypot INTEGER,
    abort_reason        TEXT
);
CREATE TABLE IF NOT EXISTS blocked_ips (
    ip          TEXT PRIMARY KEY,
    first_ts    REAL,
    last_ts     REAL,
    reason      TEXT,
    mitre_id    TEXT,
    severity    TEXT,
    hits        INTEGER DEFAULT 1,
    trap_until  REAL DEFAULT 0             -- canary'dan keyin tuzoqning o'zida ham yopiq vaqt
);
CREATE TABLE IF NOT EXISTS notifications (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        REAL,
    channel   TEXT,                        -- telegram
    status    TEXT,                        -- yuborildi | xato | o'chirilgan
    ip        TEXT,
    mitre_id  TEXT,
    text      TEXT
);
CREATE INDEX IF NOT EXISTS idx_logs_mode_ts ON attack_logs(honeypot_mode, source, ts);
CREATE INDEX IF NOT EXISTS idx_logs_session ON attack_logs(session_id);
CREATE INDEX IF NOT EXISTS idx_runs_batch ON sim_runs(batch_id);
"""


class Database:
    """Bitta ulanish + qulf (lock). WAL rejimi dashboard'ga parallel o'qish imkonini beradi."""

    def __init__(self, path=None):
        self.path = path or config.DB_PATH
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False, timeout=30)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=NORMAL")
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    # ------------------------------------------------------------------ umumiy
    def execute(self, sql, params=()):
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur.lastrowid

    def executemany(self, sql, rows):
        with self._lock:
            self._conn.executemany(sql, rows)
            self._conn.commit()

    def fetch(self, sql, params=()):
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, params).fetchall()]

    def reset(self):
        with self._lock:
            for table in ("attack_logs", "sessions", "credentials_captured", "sim_runs", "blocked_ips",
                          "notifications"):
                self._conn.execute(f"DELETE FROM {table}")
            self._conn.commit()
            self._conn.execute("VACUUM")

    def delete_source(self, source):
        """Bitta manba (masalan, eski benchmark) yozuvlarini o'chiradi, boshqalariga tegmaydi."""
        with self._lock:
            for table in ("attack_logs", "sessions", "credentials_captured", "sim_runs"):
                self._conn.execute(f"DELETE FROM {table} WHERE source=?", (source,))
            self._conn.commit()

    def close(self):
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------ yozish
    def create_session(self, s):
        self.execute(
            "INSERT INTO sessions(session_id, honeypot_mode, source, protocol, src_ip, username, "
            "client_info, start_ts) VALUES (?,?,?,?,?,?,?,?)",
            (s["session_id"], s["honeypot_mode"], s["source"], s["protocol"], s["src_ip"],
             s.get("username"), s.get("client_info"), s["start_ts"]))

    def update_session(self, session_id, **fields):
        if not fields:
            return
        cols = ", ".join(f"{k}=?" for k in fields)
        self.execute(f"UPDATE sessions SET {cols} WHERE session_id=?",
                     (*fields.values(), session_id))

    def log_event(self, e):
        return self.execute(
            "INSERT INTO attack_logs(ts, session_id, honeypot_mode, source, protocol, src_ip, "
            "event_type, payload, response_preview, attack_type, mitre_id, mitre_name, tactic, "
            "severity, is_canary_triggered, response_time_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (e["ts"], e.get("session_id"), e["honeypot_mode"], e["source"], e["protocol"],
             e.get("src_ip"), e.get("event_type"), (e.get("payload") or "")[:4000],
             (e.get("response_preview") or "")[:500], e.get("attack_type"), e.get("mitre_id"),
             e.get("mitre_name"), e.get("tactic"), e.get("severity", "info"),
             int(bool(e.get("is_canary_triggered"))), e.get("response_time_ms")))

    def log_credential(self, c):
        self.execute(
            "INSERT INTO credentials_captured(ts, session_id, honeypot_mode, source, protocol, "
            "src_ip, username, password, success) VALUES (?,?,?,?,?,?,?,?,?)",
            (c["ts"], c.get("session_id"), c["honeypot_mode"], c["source"], c["protocol"],
             c.get("src_ip"), c.get("username"), c.get("password"), int(bool(c.get("success")))))

    def add_sim_run(self, r):
        self.execute(
            "INSERT INTO sim_runs(batch_id, source, honeypot_mode, scenario, is_attack, "
            "has_canary_stage, interactive, src_ip, start_ts, end_ts, stages_total, "
            "stages_completed, actions, attacker_detected_honeypot, abort_reason) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (r["batch_id"], r["source"], r["honeypot_mode"], r["scenario"], int(r["is_attack"]),
             int(r["has_canary_stage"]), int(r["interactive"]), r.get("src_ip"), r["start_ts"],
             r["end_ts"], r["stages_total"], r["stages_completed"], r["actions"],
             int(r["attacker_detected_honeypot"]), r.get("abort_reason")))


_instance = None
_instance_lock = threading.Lock()


def get_db():
    """Butun dastur uchun yagona Database obyekti (singleton)."""
    global _instance
    with _instance_lock:
        if _instance is None or _instance.path != config.DB_PATH:
            _instance = Database(config.DB_PATH)
        return _instance


def now():
    return time.time()
