import json, os, sys
import numpy as np, matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
H = os.path.dirname(os.path.abspath(__file__)); OUT = sys.argv[1] if len(sys.argv) > 1 else H
R = json.load(open(H + "/results.json")); E2 = R["E2_manipulation"]; E1 = R["E1_detection"]["FIR-1427 (synthetic)"]
plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8, "axes.spines.top": False, "axes.spines.right": False})
D = [("plain_sha256_chain", "Plain SHA-256\nchain"), ("hmac_chain", "HMAC\nchain"), ("hmac_chain_plus_completeness", "HMAC chain +\ncompleteness")]
rows = list(E2); Z = np.array([[E2[r][d] for d, _ in D] for r in rows])
f, a = plt.subplots(figsize=(4.4, 4.6)); cm = matplotlib.colors.LinearSegmentedColormap.from_list("x", ["#f4f3f0", "#1baf7a"])
a.imshow(Z, cmap=cm, vmin=0, vmax=1, aspect="auto")
for i in range(len(rows)):
    for j in range(len(D)): a.text(j, i, f"{Z[i, j]*100:.0f}", ha="center", va="center", fontsize=7.5, color="white" if Z[i, j] > .5 else "#333")
a.set_xticks(range(len(D))); a.set_xticklabels([l for _, l in D]); a.xaxis.tick_top(); a.set_yticks(range(len(rows))); a.set_yticklabels(rows)
for s in a.spines.values(): s.set_visible(False)
f.tight_layout(); f.savefig(OUT + "/fig_manipulation.png", dpi=230); plt.close()
M = [("All findings", E1["record_level"]), ("High-confidence only", E1["record_level_high_conf_only"]), ("Baseline: single-event rules", E1["baseline_single_event_rules"]), ("Baseline: IP pivot", E1["baseline_ip_pivot"])]
f, a = plt.subplots(figsize=(4.4, 2.4)); y = np.arange(len(M))
a.barh(y - .2, [m["precision"] for _, m in M], .4, color="#2a78d6", label="Precision"); a.barh(y + .2, [m["recall"] for _, m in M], .4, color="#eb6834", label="Recall")
a.set_yticks(y); a.set_yticklabels([n for n, _ in M]); a.invert_yaxis(); a.set_xlim(0, 1.05); a.legend(frameon=False, loc="lower right")
f.tight_layout(); f.savefig(OUT + "/fig_detection.png", dpi=230); plt.close()
f, a = plt.subplots(figsize=(4.6, 2.3)); a.axis("off")
B = ["Logs: Windows,\nLinux, AWS", "Ingest + hash\n(evidence entries)", "Commit plan\nto ledger", "Agent steps\nbefore / after", "Conclusion +\nreport + s.63 draft", "Officer verifies\n+ approves"]
for i, t in enumerate(B):
    a.add_patch(plt.Rectangle((i * 1.15, 0), 0.98, 1, fc="#fdeee6" if i in (2, 3) else "#eef4fb", ec="#eb6834" if i in (2, 3) else "#2a78d6"))
    a.text(i * 1.15 + .49, .5, t, ha="center", va="center", fontsize=5.9)
    if i: a.annotate("", (i * 1.15, .5), (i * 1.15 - .17, .5), arrowprops=dict(arrowstyle="->"))
a.text(3.4, -0.25, "every arrow = an HMAC-chained ledger entry; Merkle root for proofs", ha="center", fontsize=6.3, color="#555")
a.set_xlim(-.05, 6.9); a.set_ylim(-.4, 1.05); f.tight_layout(); f.savefig(OUT + "/fig_pipeline.png", dpi=230); plt.close(); print("ok")
