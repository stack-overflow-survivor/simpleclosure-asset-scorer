"""Command line demo. Scan output carries counts and paths, never values."""

from __future__ import annotations

import argparse
import json
import sys

from .scorer import AssetExport, score_asset
from .synthetic import make_asset


def summarize(report):
    lines = [
        "Asset: %s" % report["asset"],
        "Decision: %s" % report["decision"],
        "Buyer readiness score: %.2f" % report["buyer_readiness_score"],
        "RL signal score: %.2f" % report["rl_signal_score"],
        "Price factor: %.4f" % report["price_factor"],
        "Files: %d included, %d excluded, %d duplicates" % (
            report["size"]["included_files"], report["size"]["excluded_files"],
            len(report["duplicate_files"])),
        "Lines: %d total, test ratio %.4f, documentation coverage %.4f" % (
            report["size"]["total_lines"], report["test_ratio"],
            report["documentation_coverage"]),
        "Language mix by lines: %s" % json.dumps(report["language_mix_lines"]),
        "Scan counts: %d secrets, %d PII items" % (
            report["scan"]["secret_count"], report["scan"]["pii_count"]),
        "Finding paths: %s" % (", ".join(report["scan"]["finding_paths"]) or "none"),
        "License: %s flags %s" % (report["license"], report["license_flags"] or "none"),
        "Linkage ratio: %.4f across %d pull requests" % (
            report["linkage"]["ratio"], report["linkage"]["pull_requests"]),
        "Buyer spec completeness: %.4f" % report["completeness"]["score"],
        "Price factor breakdown: %s" % json.dumps(report["price_factor_breakdown"]),
        "Manifest sha256: %s" % report["manifest"]["manifest_sha256"],
    ]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="simpleclosure-asset-scorer")
    parser.add_argument("--input", help="Path to an asset export JSON file")
    parser.add_argument("--spec", help="Path to a buyer spec JSON file")
    parser.add_argument("--profile", choices=["clean", "risky"], default="clean",
                        help="Synthetic profile when no input file is given")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--manifest", help="Write the package manifest JSON here")
    parser.add_argument("--json", action="store_true", help="Print the full report as JSON")
    args = parser.parse_args(argv)

    if args.input:
        with open(args.input, encoding="utf-8") as handle:
            asset = AssetExport.from_dict(json.load(handle))
    else:
        asset, _labels = make_asset(args.seed, args.profile)
    spec = None
    if args.spec:
        with open(args.spec, encoding="utf-8") as handle:
            spec = json.load(handle)

    report = score_asset(asset, spec)
    if args.manifest:
        with open(args.manifest, "w", encoding="utf-8") as handle:
            json.dump(report["manifest"], handle, indent=2, sort_keys=True)
            handle.write("\n")
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(summarize(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
