"""Benchmark on deterministic synthetic assets with planted labels.

Detection precision and recall match findings to planted labels by kind and
path. The baseline ranks assets by raw lines of code only, which vendor and
duplicate bulk can inflate, and predicts ready above the median line count.
"""

from __future__ import annotations

import json
import os
import statistics
import sys
import time
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from simpleclosure_asset_scorer.scorer import scan_text, score_asset
from simpleclosure_asset_scorer.synthetic import make_benchmark_set


def detected_labels(asset):
    found = []
    for entry in asset.files:
        found.extend((f.kind, f.path) for f in scan_text(entry["path"], entry["content"]))
    for message in asset.messages:
        path = "workspace/" + message.get("channel", "general")
        found.extend((f.kind, f.path) for f in scan_text(path, message.get("text", "")))
    for pr in asset.pull_requests:
        path = "pull_requests/%s" % pr["id"]
        found.extend((f.kind, f.path)
                     for f in scan_text(path, pr.get("title", "") + "\n" + pr.get("body", "")))
    for issue in asset.issues:
        path = "issues/%s" % issue["id"]
        found.extend((f.kind, f.path)
                     for f in scan_text(path, issue.get("title", "") + "\n" + issue.get("body", "")))
    return Counter(found)


def main():
    rows = make_benchmark_set()
    true_positive = false_positive = false_negative = 0
    clean_scores, risky_scores = [], []
    clean_lines, risky_lines = [], []
    scorer_correct = 0
    line_counts = []

    reports = []
    start = time.perf_counter()
    for asset, _labels, _profile in rows:
        reports.append(score_asset(asset))
    elapsed = time.perf_counter() - start

    for (asset, labels, profile), report in zip(rows, reports):
        planted = Counter(labels)
        detected = detected_labels(asset)
        true_positive += sum((planted & detected).values())
        false_positive += sum((detected - planted).values())
        false_negative += sum((planted - detected).values())
        line_counts.append(report["size"]["raw_lines"])
        if profile == "clean":
            clean_scores.append(report["buyer_readiness_score"])
            clean_lines.append(report["size"]["raw_lines"])
            scorer_correct += 1 if report["decision"] == "ready" else 0
        else:
            risky_scores.append(report["buyer_readiness_score"])
            risky_lines.append(report["size"]["raw_lines"])
            scorer_correct += 1 if report["decision"] != "ready" else 0

    median_lines = statistics.median(line_counts)
    baseline_correct = 0
    for (_asset, _labels, profile), report in zip(rows, reports):
        predicted_ready = report["size"]["raw_lines"] >= median_lines
        baseline_correct += 1 if predicted_ready == (profile == "clean") else 0

    precision = true_positive / (true_positive + false_positive) if true_positive + false_positive else 1.0
    recall = true_positive / (true_positive + false_negative) if true_positive + false_negative else 1.0
    report = {
        "assets": len(rows),
        "clean_assets": len(clean_scores),
        "risky_assets": len(risky_scores),
        "planted_findings": true_positive + false_negative,
        "detection_true_positive": true_positive,
        "detection_false_positive": false_positive,
        "detection_false_negative": false_negative,
        "detection_precision": round(precision, 4),
        "detection_recall": round(recall, 4),
        "mean_clean_readiness": round(statistics.mean(clean_scores), 2),
        "mean_risky_readiness": round(statistics.mean(risky_scores), 2),
        "readiness_separation": round(
            statistics.mean(clean_scores) - statistics.mean(risky_scores), 2),
        "mean_clean_raw_lines": round(statistics.mean(clean_lines), 1),
        "mean_risky_raw_lines": round(statistics.mean(risky_lines), 1),
        "scorer_decision_accuracy": round(scorer_correct / len(rows), 4),
        "lines_baseline_accuracy": round(baseline_correct / len(rows), 4),
        "median_lines_threshold": median_lines,
        "latency_ms_per_asset": round(elapsed * 1000.0 / len(rows), 3),
        "total_seconds": round(elapsed, 3),
        "data": "synthetic assets with planted secrets PII duplicates and missing tests",
    }
    out_path = os.path.join(os.path.dirname(__file__), "report.json")
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, sort_keys=True)
        handle.write("\n")
    for key in sorted(report):
        print("%s: %s" % (key, report[key]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
