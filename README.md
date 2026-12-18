# SimpleClosure Asset Scorer

Scores codebase and workspace assets for quality, risk, and buyer readiness before a package is priced or delivered.

![Animated workflow showing ingestion, scanning and scoring, a buyer readiness decision, and package manifest or review output](docs/workflow.svg)

## Problem And Use Case

Codebase and workspace exports from winding down companies can hold training and RL signal, but raw size says little about value.
Vendor code, generated files, and duplicates inflate line counts while secrets, personal data, weak tests, and license risk hide inside the same export.
A buyer needs a repeatable score and a verifiable package list before pricing talks start.

This adjacent proof of concept ingests a synthetic asset export with files, commits, pull requests, issues, docs, and workspace messages.
It measures structure and linkage, scans for secret and personal data patterns with counts and paths only, checks completeness against a buyer spec, and emits a package manifest with hashes and an exclusion list.
All data in this repo is synthetic, with obviously fake secret markers and example addresses planted for measurement.

On 48 synthetic assets the scorer reached detection precision 1.0000 and recall 1.0000 across 109 planted findings, with mean buyer readiness 95.66 for clean assets against 8.51 for risky assets.
Decision accuracy was 1.0000 against 0.1042 for a raw lines of code baseline, at 1.033 ms per asset.
The baseline fails in the telling direction, since risky assets averaged 259.8 raw lines against 197.4 for clean assets once vendor and duplicate bulk is counted.

## System Architecture

The pipeline keeps scanning, scoring, and packaging in separate plain Python modules with no outside dependencies.
Findings carry kind and path only, so matched values never reach logs, reports, or the manifest.
The decision step routes each asset to ready, review, or blocked with the numbers behind the call kept in the report.

```text
[Asset Export JSON]
        |
        v
[Ingest Files Commits Pull Requests Issues Messages]
        |
        v
[Exclude Vendor Generated Duplicate] ---> [Exclusion List With Reasons]
        |
        v
[Scan Secrets And Personal Data] -------> [Counts And Paths Only]
        |
        v
[Score Quality Linkage Completeness] ---> [RL Signal And Price Factor]
        |
        v
<Buyer Ready?>
   |            |
   v            v
[Package     [Review Or
 Manifest]    Blocked]
```

## Core Capabilities

* **Size And Language Mix**: Counts included and excluded files, source and test lines, raw lines, and lines per language after vendor, generated, and duplicate files are set aside.
* **Secret And Personal Data Scan**: Flags secret assignment patterns plus email, phone, and customer identifier patterns across files, messages, pull requests, and issues, reporting counts and paths without values.
* **Quality Signals**: Measures test ratio, documentation coverage from module docstrings, readme presence, and duplicate file hashes.
* **Linkage Signal**: Counts pull requests that reference real issues and issues resolved by merged pull requests, a proxy for usable task and outcome pairs.
* **License Flags**: Detects common license files and flags missing, unknown, or buyer blocked licenses such as GPL and AGPL.
* **Buyer Spec Completeness**: Checks source file count, required languages, test ratio, documentation coverage, license, pull request count, linkage, and scan limits against a spec file.
* **RL Signal And Price Factor**: Blends linkage, resolved issues, tests, docs, commits, and messages into an RL signal score, then breaks the price factor into size, quality, completeness, signal, and risk parts.
* **Package Manifest**: Lists included files with sha256 hashes and byte counts, excluded files with reasons, scan counts, and one manifest hash for delivery checks.

## Failure Modes And Guardrails

* **Secret Values In Output**: The scanner discards matched values at match time, and tests assert that planted markers never appear in the manifest or command line output.
* **Placeholder False Alarms**: Short values, known placeholders, prose password hints, and noreply addresses are ignored, and decoys for each case sit in the synthetic fixtures.
* **Bulk Inflating Size**: Vendor, generated, and duplicate files are excluded from quality lines and listed with reasons, while raw lines stay visible for comparison.
* **Blocked Assets**: Any secret above the buyer limit or a blocked license forces a blocked decision no matter how strong the quality signals look.
* **Weak Evidence**: Missing tests, thin docs, or low linkage pull the score toward review instead of ready, with each buyer spec check named in the report.
* **Empty Exports**: An asset with no files scores without crashing and lands outside ready, so a broken export cannot pass by accident.

## Tech Stack

| Layer | Choice |
| --- | --- |
| Language | Python 3.10 or newer |
| Dependencies | Standard library only |
| Tests | unittest |
| Benchmark | Plain Python script writing a JSON report |
| Diagram | Animated SVG with SMIL motion |

## Quickstart

### Prerequisites

Python 3.10 or newer is the only requirement.
No packages need installing, since the scorer uses the standard library alone.

### Run the demo

```bash
python3 -m simpleclosure_asset_scorer --profile clean
python3 -m simpleclosure_asset_scorer --input examples/risky_asset.json --spec examples/buyer_spec.json --manifest manifest.json
python3 -m simpleclosure_asset_scorer --profile risky --json
```

### Run tests and benchmark

```bash
python3 -m unittest discover -s tests -v
python3 evals/run_benchmark.py
```

## Benchmarks And Evaluation

The benchmark builds 24 clean and 24 risky synthetic assets from a fixed seed.
Risky assets carry planted secret markers, fake personal data, duplicate files, vendor bulk, missing tests, and weak linkage, while clean assets carry tests, docs, a permissive license, and linked pull requests.
Detection matches findings to planted labels by kind and path, and the baseline predicts ready when raw lines of code reach the median across all assets.

| Metric | Scorer | Lines of code baseline |
| --- | --- | --- |
| Detection precision | 1.0000 | Not measured |
| Detection recall | 1.0000 | Not measured |
| Decision accuracy | 1.0000 | 0.1042 |
| Mean clean readiness | 95.66 | Not measured |
| Mean risky readiness | 8.51 | Not measured |
| Readiness separation | 87.15 points | Not measured |
| Mean clean raw lines | 197.4 | 197.4 |
| Mean risky raw lines | 259.8 | 259.8 |
| Latency per asset | 1.033 ms | Not measured |

Perfect detection here reflects planted patterns that match the scanner rules, with decoys covering the common false alarm shapes.
It proves the counting and reporting path, not coverage against real credential formats or encoded secrets.

## Project Structure

```text
simpleclosure_asset_scorer/
  scorer.py       scanning, scoring, manifest
  synthetic.py    deterministic synthetic assets with planted labels
  cli.py          command line demo
tests/
  test_scorer.py  20 unit tests
evals/
  run_benchmark.py
  report.json
examples/
  clean_asset.json
  risky_asset.json
  buyer_spec.json
docs/
  workflow.svg
```

## Limits And Next Steps

* **Pattern Scan Depth**: The scanner catches assignment style secrets and three personal data shapes, while split, encoded, or obfuscated values would need entropy checks and format aware rules.
* **Name Detection**: Person names in messages are not scanned yet, since reliable name detection needs a maintained name list or a model with measured error rates.
* **Export Parsing**: Input is one JSON export shape, so real codebase archives and workspace exports would need parsers that shape each source into the same fields.
* **License Reading**: License detection reads the license file name and headline terms only, while mixed licensing across folders needs per file header checks.
* **Price Factor Meaning**: The price factor is a relative input for pricing talks, not a currency value, and calibrating it needs closed deal outcomes.
* **Next Steps**: Add entropy based secret checks, per file license headers, name scanning with labeled fixtures, and buyer spec profiles per asset class.
