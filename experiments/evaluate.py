"""Research experiments for the Verifiable AI Investigator paper.

E1  Detection accuracy against ground truth (synthetic case FIR-1427 and the public-style case),
    compared with two simple baselines (single-event rules only; IP-only grouping).
E2  Manipulation detection: 10 ways to falsify an investigation record, 100 trials each, checked by
    (a) a plain SHA-256 hash chain, (b) our HMAC hash chain, (c) HMAC chain + completeness check.
E3  Cost: ledger append and verify time for 1k / 10k / 50k entries.
Usage: python experiments/evaluate.py   -> experiments/results.json
"""
from __future__ import annotations
import json, os, random, sqlite3, sys, tempfile, time, warnings
from collections import Counter, defaultdict
from pathlib import Path
warnings.filterwarnings("ignore")
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT))
os.environ.setdefault("LEDGER_HMAC_KEY", "experiment-key-not-secret")
from vai.evidence import ingest, correlate  # noqa: E402
from vai.ledger.core import Ledger  # noqa: E402
from vai.ledger.tamper import copy_db, tamper_demo  # noqa: E402
from vai.ledger.hashing import sha256_hex, canonical_json  # noqa: E402
OUT = {}


# ------------------------------------------------------------------ E1
def files(d):
    return sorted(str(f) for f in (ROOT / "data/sample" / d).glob("*") if f.is_file() and not f.name.startswith("_") and f.suffix != ".md")


def score(pred, truth):
    tp = len(pred & truth); fp = len(pred - truth); fn = len(truth - pred)
    p = tp / (tp + fp) if tp + fp else 0.0; r = tp / (tp + fn) if tp + fn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r, "f1": 2 * p * r / (p + r) if p + r else 0.0}


def e1():
    res = {}
    for name, d in (("FIR-1427 (synthetic)", "case_fir_1427"), ("Public-style", "case_public")):
        ev = ingest(files(d)); fd = list(correlate(ev)); by = {e.id: e for e in ev}
        if d == "case_fir_1427":
            gt = json.load(open(ROOT / "data/sample" / d / "_ground_truth.json"))
            truth_tech = {(r["raw_ref"], r["tag"]) for r in gt["records"] if r["tag"].startswith("T")}
            decoys = {r["raw_ref"] for r in gt["decoys"]}
        else:
            gt = json.load(open(ROOT / "data/sample" / d / "_expected.json"))
            truth_tech = {(r["raw_ref"], t) for r in gt["records"] for t in r["techniques"]}
            decoys = set()
        truth_refs = {r for r, _ in truth_tech}; truth_t = {t.split(".")[0] for _, t in truth_tech}
        pred_pairs = set(); pred_refs = set(); conf = Counter()
        for f in fd:
            conf[str(f.confidence)] += 1
            for i in f.event_ids:
                if i in by:
                    pred_refs.add(by[i].raw_ref); pred_pairs.add((by[i].raw_ref, f.technique_id.split(".")[0]))
        tt = {(r, t.split(".")[0]) for r, t in truth_tech}
        hi_refs = {by[i].raw_ref for f in fd if str(f.confidence) in ("high", "Confidence.high") or getattr(f.confidence, "value", f.confidence) == "high" for i in f.event_ids if i in by}
        pred_t = {f.technique_id.split(".")[0] for f in fd}
        # baseline A: same rules but each finding kept only if its events come from a single source (no cross-source linking)
        single = set()
        for f in fd:
            srcs = {str(by[i].source) for i in f.event_ids if i in by}
            if len(srcs) == 1 and len(f.event_ids) == 1:
                single |= {by[i].raw_ref for i in f.event_ids if i in by}
        res[name] = {"events": len(ev), "findings": len(fd), "confidence": dict(conf),
                     "record_level": score(pred_refs, truth_refs), "record_level_high_conf_only": score(hi_refs, truth_refs), "decoys_flagged_high_conf": len(hi_refs & decoys), "record_technique_level": score(pred_pairs, tt),
                     "technique_level": score(pred_t, truth_t), "techniques_predicted": sorted(pred_t), "techniques_true": sorted(truth_t),
                     "decoys_flagged": len(pred_refs & decoys), "decoys_total": len(decoys),
                     "baseline_single_event_rules": score(single, truth_refs)}
        # baseline B: flag every event from any IP/user that appears in a finding (IP-only pivot)
        ips = {by[i].ip for f in fd for i in f.event_ids if i in by}
        pivot = {e.raw_ref for e in ev if e.ip in ips and e.ip}
        res[name]["baseline_ip_pivot"] = score(pivot, truth_refs)
    OUT["E1_detection"] = res


# ------------------------------------------------------------------ E2
PLAN = [{"n": i + 1, "tool": t, "input_hash": ""} for i, t in enumerate(["load_evidence", "correlate", "timeline", "map_law", "conclude", "draft_report"])]


def honest(led, skip=(), extra=False, swap=False, fake_after_only=None, replan=False, dup=None, wrong_tool=None):
    led.commit_plan(PLAN, "agent")
    order = [s["n"] for s in PLAN]
    if swap:
        i = random.randrange(len(order) - 1); order[i], order[i + 1] = order[i + 1], order[i]
    for n in order:
        tool = PLAN[n - 1]["tool"]
        if replan and n == 3:
            led.commit_plan(PLAN[:2] + PLAN[3:], "agent")
        if n in skip:
            continue
        t = wrong_tool if (wrong_tool and n == 4) else tool
        if fake_after_only != n:
            led.step_started(n, t, sha256_hex(f"in{n}"), "agent")
        led.step_finished(n, t, sha256_hex(f"out{n}"), "agent", record_ids=[f"R{n}"])
        if dup == n:
            led.step_finished(n, t, sha256_hex(f"out{n}x"), "agent", record_ids=[f"R{n}"])
        if extra and n == 3:
            led.step_started(99, "delete_evidence", sha256_hex("x"), "agent"); led.step_finished(99, "delete_evidence", sha256_hex("y"), "agent")


def plain_chain_ok(db):
    """Plain SHA-256 chain check (what many audit logs do): recompute links, ignore HMAC."""
    c = sqlite3.connect(db); rows = c.execute("SELECT seq, payload, payload_hash, prev_hash, hash FROM entries ORDER BY seq").fetchall(); c.close()
    from vai.ledger.hashing import GENESIS_HASH, compute_entry_hash
    prev = GENESIS_HASH
    for i, (seq, payload, ph, pv, h) in enumerate(rows, 1):
        if seq != i or sha256_hex(payload) != ph or pv != prev:
            return False
        prev = h
    return True


def e2(trials=100):
    random.seed(7); tmp = Path(tempfile.mkdtemp()); res = {}
    cases = {
        "outsider: edit entry": ("db", "edit", False), "outsider: delete entry": ("db", "delete", False),
        "outsider: insert entry": ("db", "insert", False), "outsider: reorder entries": ("db", "reorder", False),
        "outsider: edit + rebuild SHA-256 chain": ("db", "edit", True),
        "agent: skip a planned step": ("agent", {"skip": "rand"}), "agent: add an unplanned step": ("agent", {"extra": True}),
        "agent: run steps out of order": ("agent", {"swap": True}), "agent: change plan mid-run": ("agent", {"replan": True}),
        "agent: log result without start": ("agent", {"fake_after_only": "rand"}), "agent: report a step twice": ("agent", {"dup": "rand"}),
        "agent: use a different tool": ("agent", {"wrong_tool": "shell_exec"}),
    }
    for name, spec in cases.items():
        hits = {"plain_sha256_chain": 0, "hmac_chain": 0, "hmac_chain_plus_completeness": 0}
        for t in range(trials):
            db = str(tmp / f"{abs(hash(name))}_{t}.db"); led = Ledger(db)
            if spec[0] == "db":
                honest(led); seq = random.randint(2, len(led.entries()) - 1)
                cp = copy_db(db, db + ".c"); tamper_demo(cp, seq, spec[1], recompute_chain=spec[2]); led2 = Ledger(cp)
                ok_plain = plain_chain_ok(cp); ok_h = led2.verify().ok
                ok_c = ok_h and led2.verify_completeness(PLAN).ok
            else:
                kw = dict(spec[1])
                for k in ("skip", "fake_after_only", "dup"):
                    if kw.get(k) == "rand":
                        kw[k] = (random.randint(1, 6),) if k == "skip" else random.randint(1, 6)
                honest(led, **kw)
                ok_plain = plain_chain_ok(db); ok_h = led.verify().ok; ok_c = ok_h and led.verify_completeness(PLAN).ok
            hits["plain_sha256_chain"] += not ok_plain; hits["hmac_chain"] += not ok_h; hits["hmac_chain_plus_completeness"] += not ok_c
        res[name] = {k: v / trials for k, v in hits.items()}
    # false alarms on honest runs
    fa = {"plain_sha256_chain": 0, "hmac_chain": 0, "hmac_chain_plus_completeness": 0}
    for t in range(trials):
        db = str(tmp / f"honest_{t}.db"); led = Ledger(db); honest(led)
        fa["plain_sha256_chain"] += not plain_chain_ok(db); fa["hmac_chain"] += not led.verify().ok
        fa["hmac_chain_plus_completeness"] += not (led.verify().ok and led.verify_completeness(PLAN).ok)
    res["honest run (false alarm)"] = {k: v / trials for k, v in fa.items()}
    OUT["E2_manipulation"] = res; OUT["E2_trials"] = trials


# ------------------------------------------------------------------ E3
def e3():
    res = []; tmp = Path(tempfile.mkdtemp())
    for n in (1000, 10000, 50000):
        led = Ledger(str(tmp / f"b{n}.db"))
        t0 = time.perf_counter()
        for i in range(n):
            led.append("evidence", "system", {"i": i, "sha256": sha256_hex(str(i))})
        ta = time.perf_counter() - t0; t0 = time.perf_counter(); ok = led.verify().ok; tv = time.perf_counter() - t0
        res.append({"entries": n, "append_s": ta, "append_per_s": n / ta, "verify_s": tv, "verify_ok": ok})
    OUT["E3_cost"] = res


if __name__ == "__main__":
    e1(); print(json.dumps(OUT["E1_detection"], indent=1)[:1800])
    e2(); print(json.dumps(OUT["E2_manipulation"], indent=1))
    e3(); print(OUT["E3_cost"])
    json.dump(OUT, open(Path(__file__).parent / "results.json", "w"), indent=1)
