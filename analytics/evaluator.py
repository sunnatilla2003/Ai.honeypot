"""
analytics/evaluator.py — ilmiy baholash dvigateli: Traditional vs AI-Hybrid.

Baholash birligi — bitta simulyatsiya ssenariysi (sim_runs qatori). Ssenariy vaqt oynasi
[start_ts, end_ts] ichida shu rejimda yozilgan signallar (severity >= low) honeypot'ning qarori.

5 asosiy KPI:
  1. MTTD (ms)                 = o'rtacha (birinchi signal vaqti − hujum boshlanishi), aniqlangan hujumlar bo'yicha
  2. Interaction Depth         = hujum ssenariysidagi o'rtacha harakatlar soni (buyruq + HTTP + login)
  3. Deception Success Rate %  = interaktiv hujumchilardan honeypot'ni SEZMAGANLAR ulushi
  4. False Positive Rate %     = signal berilgan zararsiz ssenariylar ulushi
  5. Effectiveness Index 0–100 = og'irlikli yig'indi (config.EI_WEIGHTS)
Qo'shimcha: Detection Rate, Canary aniqlash, MITRE qamrovi, 95% Wilson oralig'i, z-test.
Juftlangan dizayn uchun: aniq McNemar testi (ulushlar) va ikkala rejim aniqlagan hujumlar
ustida juftlangan MTTD taqqoslash (_paired). z-test va Welch testi avvalgi hisobotlar bilan
moslik uchun saqlangan.
"""
import bisect
import json
import math
import os
import statistics
from collections import defaultdict

import config
from core.database import get_db


# ==========================================================================
#  Statistik yordamchilar (faqat standart kutubxona)
# ==========================================================================
def wilson_ci(k, n, z=1.96):
    """Ulush uchun 95% Wilson ishonch oralig'i."""
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def _norm_p(z):
    """Ikki tomonlama p-qiymat (normal taqsimot)."""
    return math.erfc(abs(z) / math.sqrt(2))


def two_proportion_z(k1, n1, k2, n2):
    if n1 == 0 or n2 == 0:
        return float("nan"), float("nan")
    p = (k1 + k2) / (n1 + n2)
    se = math.sqrt(p * (1 - p) * (1 / n1 + 1 / n2))
    if se == 0:
        return 0.0, 1.0
    z = (k1 / n1 - k2 / n2) / se
    return z, _norm_p(z)


def welch_test(a, b):
    """Welch t-testi (katta tanlama uchun normal yaqinlashuv)."""
    if len(a) < 2 or len(b) < 2:
        return float("nan"), float("nan")
    va, vb = statistics.variance(a), statistics.variance(b)
    se = math.sqrt(va / len(a) + vb / len(b))
    if se == 0:
        return 0.0, 1.0
    t = (statistics.mean(a) - statistics.mean(b)) / se
    return t, _norm_p(t)


def mcnemar_exact(b, c):
    """Juftlangan ikkilik natijalar uchun aniq (binomial) ikki tomonlama McNemar testi.

    b — faqat AI-Hybrid "ha" degan juftlar, c — faqat Traditional "ha" degan juftlar.
    Bir xil ssenariy ikkala rejimga yuborilgani uchun (juftlangan dizayn) bu test
    mustaqil tanlamalar uchun mo'ljallangan ikki ulush z-testidan to'g'riroq.
    """
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n
    return min(1.0, 2 * tail)


def paired_t(diffs):
    """Juftlangan farqlar uchun t-statistika (katta tanlamada normal yaqinlashuv)."""
    if len(diffs) < 2:
        return float("nan"), float("nan")
    sd = statistics.stdev(diffs)
    if sd == 0:
        return 0.0, 1.0
    t = statistics.mean(diffs) / (sd / math.sqrt(len(diffs)))
    return t, _norm_p(t)


def _rate(k, n):
    return k / n if n else 0.0


# ==========================================================================
#  Ma'lumotlarni yuklash
# ==========================================================================
def list_batches(source=None):
    db = get_db()
    q = ("SELECT batch_id, source, COUNT(*) AS runs, MIN(start_ts) AS started FROM sim_runs "
         + ("WHERE source=? " if source else "") + "GROUP BY batch_id ORDER BY started DESC")
    return db.fetch(q, (source,) if source else ())


def latest_batch(source):
    """Berilgan manbaning eng so'nggi batch_id si (yoki None)."""
    rows = list_batches(source)
    return rows[0]["batch_id"] if rows else None


def _load(source=None, batch_id=None):
    db = get_db()
    where, params = [], []
    if source:
        where.append("source=?")
        params.append(source)
    if batch_id:
        where.append("batch_id=?")
        params.append(batch_id)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    runs = db.fetch(f"SELECT * FROM sim_runs{clause} ORDER BY start_ts", tuple(params))
    alerts = {}
    sev = ",".join(f"'{s}'" for s in config.ALERT_SEVERITIES)
    for mode in config.MODES:
        for src in {r["source"] for r in runs}:
            rows = db.fetch(f"SELECT ts, mitre_id, severity, is_canary_triggered FROM attack_logs "
                            f"WHERE honeypot_mode=? AND source=? AND severity IN ({sev}) ORDER BY ts",
                            (mode, src))
            alerts[(mode, src)] = rows
    return runs, alerts


def _alerts_in(rows, start, end):
    keys = [r["ts"] for r in rows]
    lo = bisect.bisect_left(keys, start)
    hi = bisect.bisect_right(keys, end)
    return rows[lo:hi]


# ==========================================================================
#  Asosiy baholash
# ==========================================================================
def evaluate(source="benchmark", batch_id=None):
    """Natija: {'modes': {mode: kpi}, 'comparison': {...}, 'scenarios': [...], 'meta': {...}}"""
    runs, alerts = _load(source if source != "all" else None, batch_id)
    if not runs:
        return None

    per_mode = defaultdict(list)
    for r in runs:
        rows = _alerts_in(alerts.get((r["honeypot_mode"], r["source"]), []), r["start_ts"], r["end_ts"])
        r = dict(r)
        r["detected"] = bool(rows)
        r["ttd_ms"] = (rows[0]["ts"] - r["start_ts"]) * 1000 if rows else None
        r["canary_triggered"] = any(a["is_canary_triggered"] for a in rows)
        r["techniques"] = sorted({a["mitre_id"] for a in rows if a["mitre_id"]})
        per_mode[r["honeypot_mode"]].append(r)

    modes = {m: _kpis(per_mode.get(m, [])) for m in config.MODES}
    return {
        "meta": {"source": source, "batch_id": batch_id, "runs_total": len(runs),
                 "weights": config.EI_WEIGHTS, "depth_target": config.DEPTH_TARGET,
                 "mttd_tau_ms": config.MTTD_TAU_MS},
        "modes": modes,
        "comparison": _compare(per_mode),
        "paired": _paired(per_mode),
        "scenarios": _scenario_table(per_mode),
    }


def _pairs(per_mode):
    """Bir xil ssenariyning ikki rejimdagi natijasini juftlaydi: (batch, tartib raqami) bo'yicha."""
    def keyed(rows):
        by_batch = defaultdict(list)
        for r in sorted(rows, key=lambda r: r["id"]):
            by_batch[r["batch_id"]].append(r)
        return {(b, i): r for b, items in by_batch.items() for i, r in enumerate(items)}

    t = keyed(per_mode.get(config.MODE_TRADITIONAL, []))
    h = keyed(per_mode.get(config.MODE_HYBRID, []))
    return [(t[k], h[k]) for k in sorted(set(t) & set(h)) if t[k]["scenario"] == h[k]["scenario"]]


def _paired(per_mode):
    """Juftlangan dizayn uchun mos testlar: ulushlar — McNemar, MTTD — umumiy aniqlanganlar ustida."""
    pairs = _pairs(per_mode)
    out = {"n_pairs": len(pairs)}
    specs = [
        ("detection_rate", lambda r: r["is_attack"], lambda r: r["detected"]),
        ("fpr", lambda r: not r["is_attack"], lambda r: r["detected"]),
        ("dsr", lambda r: r["is_attack"] and r["interactive"], lambda r: not r["attacker_detected_honeypot"]),
        ("canary_detection_rate", lambda r: r["is_attack"] and r["has_canary_stage"],
         lambda r: r["canary_triggered"]),
    ]
    for name, select, flag in specs:
        sel = [(t, h) for t, h in pairs if select(t)]
        b = sum(1 for t, h in sel if flag(h) and not flag(t))
        c = sum(1 for t, h in sel if flag(t) and not flag(h))
        out[name] = {"n": len(sel), "only_hybrid": b, "only_traditional": c,
                     "both": sum(1 for t, h in sel if flag(t) and flag(h)),
                     "p_value": mcnemar_exact(b, c), "test": "exact McNemar (paired)"}
    common = [(t, h) for t, h in pairs if t["is_attack"] and t["ttd_ms"] is not None and h["ttd_ms"] is not None]
    diffs = [h["ttd_ms"] - t["ttd_ms"] for t, h in common]
    tstat, p = paired_t(diffs)
    out["mttd_common_ms"] = {
        "n": len(common),
        "traditional": statistics.mean(t["ttd_ms"] for t, _ in common) if common else 0.0,
        "ai_hybrid": statistics.mean(h["ttd_ms"] for _, h in common) if common else 0.0,
        "z": tstat, "p_value": p, "test": "paired t-test, attacks detected by both"}
    return out


def _kpis(rows):
    attacks = [r for r in rows if r["is_attack"]]
    benign = [r for r in rows if not r["is_attack"]]
    interactive = [r for r in attacks if r["interactive"]]
    canary_runs = [r for r in attacks if r["has_canary_stage"]]

    det = sum(r["detected"] for r in attacks)
    fp = sum(r["detected"] for r in benign)
    deceived = sum(not r["attacker_detected_honeypot"] for r in interactive)
    canary_hit = sum(r["canary_triggered"] for r in canary_runs)
    ttd = [r["ttd_ms"] for r in attacks if r["ttd_ms"] is not None]
    depth = [r["actions"] for r in attacks]
    completion = [r["stages_completed"] / r["stages_total"] for r in attacks if r["stages_total"]]

    dr = _rate(det, len(attacks))
    fpr = _rate(fp, len(benign))
    dsr = _rate(deceived, len(interactive))
    mttd = statistics.mean(ttd) if ttd else 0.0
    avg_depth = statistics.mean(depth) if depth else 0.0

    w = config.EI_WEIGHTS
    components = {
        "detection_rate": dr,
        "deception_success": dsr,
        "specificity": 1 - fpr,
        "interaction_depth": min(1.0, avg_depth / config.DEPTH_TARGET),
        "mttd_score": math.exp(-mttd / config.MTTD_TAU_MS) if ttd else 0.0,
    }
    ei = 100 * sum(w[k] * components[k] for k in w)

    return {
        "n_runs": len(rows), "n_attack": len(attacks), "n_benign": len(benign),
        "n_interactive": len(interactive), "n_canary_runs": len(canary_runs),
        "detected": det, "false_positives": fp, "deceived": deceived, "canary_detected": canary_hit,
        "detection_rate": dr, "detection_rate_ci": wilson_ci(det, len(attacks)),
        "fpr": fpr, "fpr_ci": wilson_ci(fp, len(benign)),
        "dsr": dsr, "dsr_ci": wilson_ci(deceived, len(interactive)),
        "canary_detection_rate": _rate(canary_hit, len(canary_runs)),
        "mttd_ms": mttd,
        "mttd_median_ms": statistics.median(ttd) if ttd else 0.0,
        "mttd_p95_ms": sorted(ttd)[int(0.95 * (len(ttd) - 1))] if ttd else 0.0,
        "interaction_depth": avg_depth,
        "attack_chain_completion": statistics.mean(completion) if completion else 0.0,
        "mitre_coverage": len({t for r in attacks for t in r["techniques"]}),
        "ei_components": components,
        "effectiveness_index": round(ei, 2),
        "_ttd": ttd, "_depth": depth,
    }


def _compare(per_mode):
    t, h = per_mode.get(config.MODE_TRADITIONAL, []), per_mode.get(config.MODE_HYBRID, [])
    kt, kh = _kpis(t), _kpis(h)
    out = {}
    pairs = [("detection_rate", "detected", "n_attack"), ("fpr", "false_positives", "n_benign"),
             ("dsr", "deceived", "n_interactive"), ("canary_detection_rate", "canary_detected", "n_canary_runs")]
    for name, k, n in pairs:
        z, p = two_proportion_z(kh[k], kh[n], kt[k], kt[n])
        out[name] = {"traditional": kt[name], "ai_hybrid": kh[name], "z": z, "p_value": p,
                     "test": "two-proportion z-test"}
    for name, key in [("mttd_ms", "_ttd"), ("interaction_depth", "_depth")]:
        tstat, p = welch_test(kh[key], kt[key])
        out[name] = {"traditional": kt[name], "ai_hybrid": kh[name], "z": tstat, "p_value": p,
                     "test": "Welch t-test (normal approx.)"}
    out["effectiveness_index"] = {"traditional": kt["effectiveness_index"],
                                  "ai_hybrid": kh["effectiveness_index"],
                                  "delta": kh["effectiveness_index"] - kt["effectiveness_index"]}
    return out


def _scenario_table(per_mode):
    rows = []
    for mode, items in per_mode.items():
        groups = defaultdict(list)
        for r in items:
            groups[r["scenario"]].append(r)
        for name, g in sorted(groups.items()):
            inter = [r for r in g if r["interactive"]]
            rows.append({
                "honeypot_mode": mode, "scenario": name, "is_attack": bool(g[0]["is_attack"]),
                "runs": len(g),
                "alert_rate": _rate(sum(r["detected"] for r in g), len(g)),
                "avg_actions": statistics.mean(r["actions"] for r in g),
                "deceived_rate": _rate(sum(not r["attacker_detected_honeypot"] for r in inter), len(inter))
                if inter else None,
                "chain_completion": statistics.mean(r["stages_completed"] / r["stages_total"] for r in g),
                "avg_ttd_ms": statistics.mean([r["ttd_ms"] for r in g if r["ttd_ms"] is not None])
                if any(r["ttd_ms"] is not None for r in g) else None,
            })
    return rows


def radar_axes(kpi):
    """Radar diagramma uchun 0–100 ga normallashtirilgan o'qlar."""
    c = kpi["ei_components"]
    return {
        "Detection": 100 * c["detection_rate"],
        "Deception": 100 * c["deception_success"],
        "Specificity (1−FPR)": 100 * c["specificity"],
        "Interaction depth": 100 * c["interaction_depth"],
        "Speed (MTTD)": 100 * c["mttd_score"],
        "Canary detection": 100 * kpi["canary_detection_rate"],
    }


def public_report(result):
    """Ichki (_ bilan boshlanuvchi) maydonlarni olib tashlab, JSON uchun tayyorlaydi."""
    if not result:
        return None
    clean = json.loads(json.dumps(result, default=str))
    for m in clean["modes"].values():
        for k in [k for k in m if k.startswith("_")]:
            m.pop(k)
    return clean


def kpi_rows(result):
    """Jadval: har bir KPI uchun Traditional / AI-Hybrid qiymatlari."""
    t, h = result["modes"][config.MODE_TRADITIONAL], result["modes"][config.MODE_HYBRID]
    spec = [("MTTD (ms)", "mttd_ms", False, "{:.0f}"),
            ("Interaction Depth (actions)", "interaction_depth", True, "{:.2f}"),
            ("Deception Success Rate (%)", "dsr", True, "pct"),
            ("False Positive Rate (%)", "fpr", False, "pct"),
            ("Effectiveness Index (0-100)", "effectiveness_index", True, "{:.1f}"),
            ("Detection Rate (%)", "detection_rate", True, "pct"),
            ("Canary detection (%)", "canary_detection_rate", True, "pct"),
            ("Attack chain completion (%)", "attack_chain_completion", True, "pct"),
            ("MITRE techniques covered", "mitre_coverage", True, "{:.0f}")]
    rows = []
    for label, key, higher_better, fmt in spec:
        tv, hv = t[key], h[key]
        f = (lambda v: f"{100 * v:.1f}") if fmt == "pct" else (lambda v, f=fmt: f.format(v))
        better = "≈" if abs(tv - hv) < 1e-9 else (
            "AI-Hybrid" if (hv > tv) == higher_better else "Traditional")
        rows.append({"metric": label, "traditional": f(tv), "ai_hybrid": f(hv), "better": better})
    return rows


def print_report(result):
    if not result:
        print("Baholash uchun ma'lumot yo'q. Avval: python main.py benchmark")
        return
    m = result["meta"]
    print("\n" + "=" * 78)
    print(f"  HONEYPOT SAMARADORLIGI: Traditional vs AI-Hybrid   (manba: {m['source']}, "
          f"ssenariylar: {m['runs_total']})")
    print("=" * 78)
    print(f"  {'KPI':34} {'Traditional':>14} {'AI-Hybrid':>14}   Yaxshiroq")
    for r in kpi_rows(result):
        print(f"  {r['metric']:34} {r['traditional']:>14} {r['ai_hybrid']:>14}   {r['better']}")
    print("-" * 78)
    print("  Statistik ahamiyatlilik (p < 0.05 = ahamiyatli farq):")
    for k, v in result["comparison"].items():
        if "p_value" in v:
            p = v["p_value"]
            if p != p:                                   # NaN: tanlamada bu turdagi ssenariy yo'q
                print(f"   {k:24} n/a (tanlamada yetarli ssenariy yo'q)")
                continue
            sig = "ahamiyatli" if p < 0.05 else "ahamiyatsiz"
            print(f"   {k:24} stat={v['z']:+7.2f}  p={p:.4f}  ({v['test']}) -> {sig}")
    paired = result.get("paired") or {}
    if paired.get("n_pairs"):
        print("-" * 78)
        print(f"  Juftlangan testlar (bir xil ssenariy ikkala rejimda, juftlar: {paired['n_pairs']}):")
        for k in ("detection_rate", "fpr", "dsr", "canary_detection_rate"):
            v = paired[k]
            sig = "ahamiyatli" if v["p_value"] < 0.05 else "ahamiyatsiz"
            print(f"   {k:24} faqat H={v['only_hybrid']:4}  faqat T={v['only_traditional']:4}  "
                  f"p={v['p_value']:.2e}  (McNemar) -> {sig}")
        m = paired["mttd_common_ms"]
        if m["n"] >= 2:
            print(f"   {'mttd (umumiy aniqlangan)':24} n={m['n']}  T={m['traditional']:.0f} ms  "
                  f"H={m['ai_hybrid']:.0f} ms  p={m['p_value']:.2e}  (juftlangan t)")
    print("=" * 78)


def export_report(result, out_dir=None):
    out_dir = out_dir or config.REPORT_DIR
    os.makedirs(out_dir, exist_ok=True)
    path_json = os.path.join(out_dir, "evaluation_report.json")
    with open(path_json, "w", encoding="utf-8") as f:
        json.dump(public_report(result), f, ensure_ascii=False, indent=2)
    path_csv = os.path.join(out_dir, "kpi_comparison.csv")
    with open(path_csv, "w", encoding="utf-8-sig") as f:
        f.write("metric,traditional,ai_hybrid,better\n")
        for r in kpi_rows(result):
            f.write(f"\"{r['metric']}\",{r['traditional']},{r['ai_hybrid']},{r['better']}\n")
    return path_json, path_csv
