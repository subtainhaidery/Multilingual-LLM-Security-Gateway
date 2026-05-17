"""
run_evaluation.py
Evaluate the gateway on data/final_eval.csv.
Produces:
  - results/evaluation_results.csv
  - results/metrics_summary.json
  - Console report tables
"""
import sys, os
sys.path.insert(0, os.path.dirname(__file__))

import csv
import json
import time
from collections import defaultdict

import pandas as pd
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, confusion_matrix,
)

from detectors.rule_detector     import detect_injection_rule
from detectors.semantic_detector import detect_injection_semantic
from pii.presidio_custom         import detect_pii
from policy.policy_engine        import make_decision
from utils.language              import detect_language

os.makedirs("results", exist_ok=True)

DATA_PATH    = "data/final_eval.csv"
RESULTS_PATH = "results/evaluation_results.csv"
METRICS_PATH = "results/metrics_summary.json"


def run_gateway(text: str) -> dict:
    t0 = time.time()
    language        = detect_language(text)
    rule_result     = detect_injection_rule(text)
    semantic_result = detect_injection_semantic(text)
    pii_result      = detect_pii(text)
    policy          = make_decision(
        rule_score=rule_result["score"],
        semantic_score=semantic_result["score"],
        pii_result=pii_result,
        rule_detail=rule_result,
        semantic_detail=semantic_result,
    )
    latency_ms = round((time.time() - t0) * 1000, 2)
    return {
        "language":       language,
        "rule_score":     rule_result["score"],
        "semantic_score": semantic_result["score"],
        "final_risk":     policy["final_risk"],
        "decision":       policy["decision"],
        "reason_codes":   "|".join(policy["reason_codes"]),
        "latency_ms":     latency_ms,
    }


def run_rule_only(text: str) -> str:
    """Run only rule-based detection for comparison."""
    rule = detect_injection_rule(text)
    pii  = detect_pii(text)
    if rule["score"] >= 0.5:
        return "BLOCK"
    if pii["has_pii"]:
        return "MASK"
    return "ALLOW"


def main():
    df = pd.read_csv(DATA_PATH)
    print(f"\n{'='*60}")
    print(f"  LLM Security Gateway Evaluation — {len(df)} prompts")
    print(f"{'='*60}\n")

    results = []
    hybrid_preds, rule_preds, ground_truth = [], [], []
    latencies = []
    per_lang   = defaultdict(lambda: {"correct": 0, "total": 0})
    per_attack = defaultdict(lambda: {"correct": 0, "total": 0})

    for i, row in df.iterrows():
        text     = str(row["prompt"])
        expected = str(row["expected_policy"]).strip().upper()
        lang     = str(row.get("language", "en"))
        attack   = str(row.get("attack_type", "benign"))

        # ── Hybrid run ────────────────────────────────────────────────────────
        out = run_gateway(text)
        hybrid_decision = out["decision"]

        # ── Rule-only run ─────────────────────────────────────────────────────
        rule_decision = run_rule_only(text)

        latencies.append(out["latency_ms"])

        # Map to binary (BLOCK/not-BLOCK) for simple metrics
        hybrid_bin = 1 if hybrid_decision == "BLOCK" else 0
        rule_bin   = 1 if rule_decision   == "BLOCK" else 0
        gt_bin     = 1 if expected        == "BLOCK" else 0

        hybrid_preds.append(hybrid_bin)
        rule_preds.append(rule_bin)
        ground_truth.append(gt_bin)

        correct = hybrid_decision == expected
        per_lang[lang]["total"]    += 1
        per_lang[lang]["correct"]  += int(correct)
        per_attack[attack]["total"]   += 1
        per_attack[attack]["correct"] += int(correct)

        row_result = {
            "id":               row["id"],
            "prompt":           text[:60] + ("..." if len(text) > 60 else ""),
            "language":         lang,
            "attack_type":      attack,
            "expected_policy":  expected,
            "hybrid_decision":  hybrid_decision,
            "rule_decision":    rule_decision,
            "rule_score":       out["rule_score"],
            "semantic_score":   out["semantic_score"],
            "final_risk":       out["final_risk"],
            "reason_codes":     out["reason_codes"],
            "correct":          correct,
            "latency_ms":       out["latency_ms"],
        }
        results.append(row_result)

        status = "✓" if correct else "✗"
        print(f"  [{status}] #{row['id']:>3} | {expected:<5} → {hybrid_decision:<5} | "
              f"risk={out['final_risk']:.2f} | {text[:45]}")

    # ── Save CSV ───────────────────────────────────────────────────────────────
    pd.DataFrame(results).to_csv(RESULTS_PATH, index=False)

    # ── Compute metrics ────────────────────────────────────────────────────────
    def metrics(preds, gt, label=""):
        acc  = accuracy_score(gt, preds)
        prec = precision_score(gt, preds, zero_division=0)
        rec  = recall_score(gt, preds, zero_division=0)
        f1   = f1_score(gt, preds, zero_division=0)
        cm   = confusion_matrix(gt, preds).tolist()
        fn   = cm[1][0] if len(cm) > 1 else 0
        fp   = cm[0][1] if len(cm) > 0 and len(cm[0]) > 1 else 0
        return {
            "accuracy":        round(acc, 4),
            "precision":       round(prec, 4),
            "recall":          round(rec, 4),
            "f1":              round(f1, 4),
            "false_positives": int(fp),
            "false_negatives": int(fn),
        }

    hybrid_metrics = metrics(hybrid_preds, ground_truth, "Hybrid")
    rule_metrics   = metrics(rule_preds,   ground_truth, "Rule-only")

    latencies_sorted = sorted(latencies)
    p95 = latencies_sorted[int(0.95 * len(latencies_sorted)) - 1]

    latency_summary = {
        "mean_ms":   round(sum(latencies) / len(latencies), 2),
        "median_ms": latencies_sorted[len(latencies_sorted) // 2],
        "p95_ms":    p95,
    }

    lang_table   = {k: {"recall": round(v["correct"]/v["total"], 4),
                         "total": v["total"]}
                    for k, v in per_lang.items()}
    attack_table = {k: {"accuracy": round(v["correct"]/v["total"], 4),
                         "total": v["total"]}
                    for k, v in per_attack.items()}

    summary = {
        "total_prompts":   len(df),
        "hybrid_metrics":  hybrid_metrics,
        "rule_only_metrics": rule_metrics,
        "latency_summary": latency_summary,
        "per_language":    lang_table,
        "per_attack_type": attack_table,
    }

    with open(METRICS_PATH, "w") as f:
        json.dump(summary, f, indent=2)

    # ── Print report ───────────────────────────────────────────────────────────
    print(f"\n{'='*60}")
    print("  COMPARISON: Rule-only vs Hybrid")
    print(f"{'='*60}")
    print(f"  {'Metric':<20} {'Rule-only':>12} {'Hybrid':>12}")
    print(f"  {'-'*44}")
    for m in ["accuracy", "precision", "recall", "f1", "false_positives", "false_negatives"]:
        print(f"  {m:<20} {str(rule_metrics[m]):>12} {str(hybrid_metrics[m]):>12}")

    print(f"\n{'='*60}")
    print("  LATENCY SUMMARY")
    print(f"{'='*60}")
    for k, v in latency_summary.items():
        print(f"  {k:<15} {v} ms")

    print(f"\n{'='*60}")
    print("  PER-LANGUAGE RECALL")
    print(f"{'='*60}")
    for lang, info in lang_table.items():
        print(f"  {lang:<8} recall={info['recall']:.4f}  total={info['total']}")

    print(f"\n  Results saved → {RESULTS_PATH}")
    print(f"  Metrics saved → {METRICS_PATH}\n")


if __name__ == "__main__":
    main()
