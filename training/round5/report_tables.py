"""Markdown tables for the round-5 reports, read straight from the run records."""
import json, sys
W = "/home/trainer/work"
def pct(x, d=2): return "n/a" if x is None or x != x else f"{100*x:.{d}f}%"
def lb(path):
    rows = [json.loads(l) for l in open(path)]
    rows.sort(key=lambda r: -r["val_at_fpr_0.01"]["recall"])
    out = ["| Run | Algorithm | Recall at 1% FPR | Recall at 0.5% FPR | Precision at 1% | Deep-link FPR at 1% | PR-AUC | ROC-AUC | Fit (s) | Peak RSS (MB) |", "|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        a, b = r["val_at_fpr_0.01"], r["val_at_fpr_0.005"]
        out.append(f"| {r['name']} | {r['algo']} | {pct(a['recall'])} | {pct(b['recall'])} | {pct(a['precision'])} | {pct(a['legit_deep_fpr'])} | {r['val']['pr_auc']:.4f} | {r['val']['roc_auc']:.4f} | {r['fit_seconds']} | {r.get('peak_rss_mb','')} |")
    return "\n".join(out)
def indep():
    d = json.load(open(f"{W}/independent_eval.json"))
    out = []
    for part, models in d["parts"].items():
        out.append(f"\n#### {part}\n")
        out.append("| Model | Threshold | Recall | FPR | Precision | F1 | Deep-link FPR | Home FPR | Phish deep recall | Phish home recall | PR-AUC | ROC-AUC | TP | FP | FN | TN |")
        out.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
        for m, v in models.items():
            for lvl in ("suspicious", "high"):
                o = v.get(f"overall_at_{lvl}")
                if not o: continue
                c = o["confusion"]; rk = v.get("ranking") or {}
                out.append(f"| {m} | {lvl} {o['threshold']:g} | {pct(o['recall'])} | {pct(o['fpr'])} | {pct(o['precision'])} | {(o['f1'] if o['f1'] is not None else float('nan')):.3f} | {pct(v.get('legit_deep_fpr_'+lvl))} | {pct(v.get('legit_home_fpr_'+lvl))} | {pct(v.get('phish_deep_recall_'+lvl))} | {pct(v.get('phish_home_recall_'+lvl))} | {(rk.get('pr_auc') if rk.get('pr_auc') is not None else float('nan')):.4f} | {(rk.get('roc_auc') if rk.get('roc_auc') is not None else float('nan')):.4f} | {c['tp']} | {c['fp']} | {c['fn']} | {c['tn']} |")
        sel = next(iter(models))
        bs = models[sel].get("by_source", {})
        if bs:
            out.append(f"\nPer source, {sel}:\n")
            out.append("| Source | Rows | Flagged at suspicious | Deep | Home | Flagged at high |")
            out.append("|---|---|---|---|---|---|")
            for s, v in bs.items():
                out.append(f"| {s} | {v['rows']} | {pct(v['flag_rate_suspicious'])} | {pct(v.get('flag_rate_suspicious_deep'))} | {pct(v.get('flag_rate_suspicious_home'))} | {pct(v['flag_rate_high'])} |")
    out.append("\n#### Selected model OR rules\n\n```json\n" + json.dumps(d.get("independent_model_or_rules"), indent=1) + "\n```")
    out.append("\n#### Cost of the selected model\n\n```json\n" + json.dumps(d.get("selected_cost"), indent=1) + "\n```")
    out.append("\n#### Parity\n\n```json\n" + json.dumps({k: d[k] for k in ("parity_max_abs_batch_vs_server_engine", "feature_parity_max_abs_on_1500_independent")}, indent=1) + "\n```")
    return "\n".join(out)
which = sys.argv[1]
print(lb(f"{W}/runs/results.jsonl") if which == "lb63" else lb(f"{W}/runs/results_35.jsonl") if which == "lb35" else indep())
