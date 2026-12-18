"""Asset quality, risk, and buyer readiness scoring for codebase exports.

The scorer ingests a synthetic asset export (files, commits, pull requests,
issues, docs, and workspace messages), measures size and structure, scans for
secret and PII patterns while reporting counts and paths only, checks license
flags and buyer spec completeness, and emits a verifiable package manifest.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass, field

LANGUAGES = {
    ".py": "Python",
    ".js": "JavaScript",
    ".ts": "TypeScript",
    ".go": "Go",
    ".java": "Java",
    ".rb": "Ruby",
    ".sql": "SQL",
    ".md": "Markdown",
    ".json": "JSON",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".toml": "TOML",
    ".sh": "Shell",
}

VENDOR_MARKERS = ("vendor/", "node_modules/", "third_party/", "dist/", "build/")
GENERATED_MARKERS = ("generated/", "_pb2.py", ".min.js", ".generated.")

SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|api[_-]?token|access[_-]?token|auth[_-]?token|secret|password|credential|private[_-]?key)\b"
    r"\s*[:=]\s*['\"]([^'\"\s]{12,})['\"]"
)
SYNTHETIC_MARKER = re.compile(r"\bSYNTHETIC_[A-Z_]+_VALUE_\d+\b")
PLACEHOLDER_VALUES = {
    "changeme1234",
    "placeholder1",
    "your_token_here",
    "example_value_1",
    "redacted_value",
}

EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
PHONE_PATTERN = re.compile(r"\b\d{3}-\d{3}-\d{4}\b")
CUSTOMER_PATTERN = re.compile(r"\bCUST-\d{4,}\b")
ISSUE_REF = re.compile(r"#(\d+)\b")


@dataclass
class Finding:
    """One scan hit. Values are never stored, only kind and location."""

    kind: str
    path: str


@dataclass
class AssetExport:
    name: str
    files: list = field(default_factory=list)
    commits: list = field(default_factory=list)
    pull_requests: list = field(default_factory=list)
    issues: list = field(default_factory=list)
    messages: list = field(default_factory=list)

    @classmethod
    def from_dict(cls, data):
        return cls(
            name=data.get("name", "unnamed asset"),
            files=data.get("files", []),
            commits=data.get("commits", []),
            pull_requests=data.get("pull_requests", []),
            issues=data.get("issues", []),
            messages=data.get("messages", []),
        )


DEFAULT_BUYER_SPEC = {
    "min_source_files": 4,
    "required_languages": ["Python"],
    "min_test_ratio": 0.25,
    "min_doc_coverage": 0.5,
    "require_license": True,
    "blocked_licenses": ["GPL", "AGPL"],
    "min_pull_requests": 3,
    "min_linkage_ratio": 0.5,
    "max_secret_count": 0,
    "max_pii_count": 0,
}


def extension(path):
    dot = path.rfind(".")
    return path[dot:].lower() if dot >= 0 else ""


def exclusion_reason(path):
    lowered = path.lower()
    if any(marker in lowered for marker in VENDOR_MARKERS):
        return "vendor"
    if any(marker in lowered for marker in GENERATED_MARKERS):
        return "generated"
    return None


def is_test_path(path):
    lowered = path.lower()
    name = lowered.rsplit("/", 1)[-1]
    return (
        "/tests/" in lowered
        or lowered.startswith("tests/")
        or name.startswith("test_")
        or name.endswith("_test.py")
        or name.endswith(".test.js")
    )


def content_hash(content):
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def scan_text(path, text):
    """Return findings for one text blob. Matched values are discarded."""
    findings = []
    secret_spans = []
    for match in SECRET_ASSIGNMENT.finditer(text):
        value = match.group(2)
        if value.lower() in PLACEHOLDER_VALUES:
            continue
        findings.append(Finding("secret", path))
        secret_spans.append(match.span(2))
    for match in SYNTHETIC_MARKER.finditer(text):
        if any(start <= match.start() < end for start, end in secret_spans):
            continue
        findings.append(Finding("secret", path))
    for match in EMAIL_PATTERN.finditer(text):
        if match.group(0).lower().startswith("noreply@"):
            continue
        findings.append(Finding("pii_email", path))
    for _ in PHONE_PATTERN.finditer(text):
        findings.append(Finding("pii_phone", path))
    for _ in CUSTOMER_PATTERN.finditer(text):
        findings.append(Finding("pii_customer_id", path))
    return findings


def detect_license(files):
    for entry in files:
        name = entry["path"].rsplit("/", 1)[-1].upper()
        if name.startswith("LICENSE") or name.startswith("COPYING"):
            text = entry["content"].upper()
            for label in ("AGPL", "GPL", "APACHE", "MIT", "BSD", "PROPRIETARY"):
                if label in text:
                    return label.title() if label in ("APACHE", "PROPRIETARY") else label
            return "Unknown"
    return None


def linkage_signal(asset):
    issue_ids = {issue["id"] for issue in asset.issues}
    if not asset.pull_requests:
        return {"linked_pull_requests": 0, "pull_requests": 0, "ratio": 0.0,
                "resolved_issues": 0, "issues": len(asset.issues)}
    linked = 0
    resolved = set()
    for pr in asset.pull_requests:
        refs = set(pr.get("linked_issues", []))
        refs.update(int(ref) for ref in ISSUE_REF.findall(pr.get("body", "")))
        refs.update(int(ref) for ref in ISSUE_REF.findall(pr.get("title", "")))
        hits = refs & issue_ids
        if hits:
            linked += 1
            if pr.get("merged"):
                resolved.update(hits)
    return {
        "linked_pull_requests": linked,
        "pull_requests": len(asset.pull_requests),
        "ratio": round(linked / len(asset.pull_requests), 4),
        "resolved_issues": len(resolved),
        "issues": len(asset.issues),
    }


def score_asset(asset, buyer_spec=None):
    spec = dict(DEFAULT_BUYER_SPEC)
    if buyer_spec:
        spec.update(buyer_spec)

    included, excluded = [], []
    seen_hashes = {}
    duplicate_paths = []
    for entry in asset.files:
        path, content = entry["path"], entry["content"]
        reason = exclusion_reason(path)
        digest = content_hash(content)
        if reason:
            excluded.append({"path": path, "reason": reason, "sha256": digest})
            continue
        if digest in seen_hashes:
            duplicate_paths.append(path)
            excluded.append({"path": path, "reason": "duplicate", "sha256": digest,
                             "duplicate_of": seen_hashes[digest]})
            continue
        seen_hashes[digest] = path
        included.append(entry)

    language_lines = Counter()
    source_lines = test_lines = total_lines = 0
    source_files = test_files = doc_files = 0
    python_files = python_documented = 0
    for entry in included:
        lines = entry["content"].count("\n") + (1 if entry["content"] else 0)
        total_lines += lines
        language = LANGUAGES.get(extension(entry["path"]), "Other")
        language_lines[language] += lines
        if extension(entry["path"]) == ".md":
            doc_files += 1
        if is_test_path(entry["path"]):
            test_files += 1
            test_lines += lines
        elif language not in ("Markdown", "JSON", "YAML", "TOML", "Other"):
            source_files += 1
            source_lines += lines
            if extension(entry["path"]) == ".py":
                python_files += 1
                if '"""' in entry["content"] or "'''" in entry["content"]:
                    python_documented += 1

    test_ratio = round(test_lines / source_lines, 4) if source_lines else 0.0
    doc_coverage = round(python_documented / python_files, 4) if python_files else 0.0
    has_readme = any(e["path"].rsplit("/", 1)[-1].lower() == "readme.md" for e in included)

    findings = []
    for entry in asset.files:
        findings.extend(scan_text(entry["path"], entry["content"]))
    for message in asset.messages:
        findings.extend(scan_text("workspace/" + message.get("channel", "general"),
                                  message.get("text", "")))
    for pr in asset.pull_requests:
        findings.extend(scan_text("pull_requests/%s" % pr["id"],
                                  pr.get("title", "") + "\n" + pr.get("body", "")))
    for issue in asset.issues:
        findings.extend(scan_text("issues/%s" % issue["id"],
                                  issue.get("title", "") + "\n" + issue.get("body", "")))

    secret_count = sum(1 for f in findings if f.kind == "secret")
    pii_count = sum(1 for f in findings if f.kind.startswith("pii_"))
    pii_by_kind = dict(Counter(f.kind for f in findings if f.kind.startswith("pii_")))
    finding_paths = sorted({f.path for f in findings})

    license_name = detect_license(asset.files)
    license_flags = []
    if license_name is None:
        license_flags.append("missing_license")
    elif license_name in spec["blocked_licenses"]:
        license_flags.append("blocked_license")
    elif license_name == "Unknown":
        license_flags.append("unknown_license")

    linkage = linkage_signal(asset)
    languages_present = {lang for lang, count in language_lines.items() if count > 0}

    checks = {
        "min_source_files": source_files >= spec["min_source_files"],
        "required_languages": all(lang in languages_present
                                  for lang in spec["required_languages"]),
        "min_test_ratio": test_ratio >= spec["min_test_ratio"],
        "min_doc_coverage": doc_coverage >= spec["min_doc_coverage"],
        "license_present": (license_name is not None) if spec["require_license"] else True,
        "license_allowed": license_name not in spec["blocked_licenses"],
        "min_pull_requests": len(asset.pull_requests) >= spec["min_pull_requests"],
        "min_linkage_ratio": linkage["ratio"] >= spec["min_linkage_ratio"],
        "secret_limit": secret_count <= spec["max_secret_count"],
        "pii_limit": pii_count <= spec["max_pii_count"],
    }
    completeness = round(sum(checks.values()) / len(checks), 4)

    resolved_ratio = (linkage["resolved_issues"] / linkage["issues"]
                      if linkage["issues"] else 0.0)
    commit_signal = min(1.0, len(asset.commits) / 40.0)
    message_signal = min(1.0, len(asset.messages) / 30.0)
    rl_signal = round(100.0 * (
        0.30 * linkage["ratio"]
        + 0.20 * resolved_ratio
        + 0.20 * min(1.0, test_ratio / 0.5)
        + 0.15 * doc_coverage
        + 0.10 * commit_signal
        + 0.05 * message_signal
    ), 2)

    quality = (
        0.30 * min(1.0, test_ratio / 0.5)
        + 0.25 * doc_coverage
        + 0.25 * linkage["ratio"]
        + 0.20 * completeness
    )
    risk_penalty = min(0.70, 0.10 * secret_count + 0.04 * pii_count
                       + 0.15 * len(license_flags)
                       + 0.02 * len(duplicate_paths))
    readiness = round(max(0.0, 100.0 * quality * (1.0 - risk_penalty)
                          - 2.0 * secret_count - 0.75 * pii_count), 2)
    if secret_count > spec["max_secret_count"] or "blocked_license" in license_flags:
        decision = "blocked"
    elif readiness >= 60.0 and completeness >= 0.8:
        decision = "ready"
    else:
        decision = "review"

    size_factor = round(math.log10(1 + total_lines), 4)
    price_breakdown = {
        "size_factor": size_factor,
        "quality_multiplier": round(0.4 + 0.6 * quality, 4),
        "completeness_multiplier": round(0.5 + 0.5 * completeness, 4),
        "rl_signal_multiplier": round(0.6 + 0.4 * rl_signal / 100.0, 4),
        "risk_discount": round(1.0 - risk_penalty, 4),
    }
    price_factor = round(
        price_breakdown["size_factor"]
        * price_breakdown["quality_multiplier"]
        * price_breakdown["completeness_multiplier"]
        * price_breakdown["rl_signal_multiplier"]
        * price_breakdown["risk_discount"], 4)

    manifest_entries = [
        {"path": e["path"], "sha256": content_hash(e["content"]),
         "bytes": len(e["content"].encode("utf-8")),
         "language": LANGUAGES.get(extension(e["path"]), "Other")}
        for e in sorted(included, key=lambda item: item["path"])
    ]
    manifest_seed = "\n".join(
        "%s %s" % (entry["path"], entry["sha256"]) for entry in manifest_entries)
    manifest = {
        "asset": asset.name,
        "decision": decision,
        "included_files": manifest_entries,
        "excluded_files": sorted(excluded, key=lambda item: item["path"]),
        "scan_counts": {"secrets": secret_count, "pii": pii_count,
                        "pii_by_kind": pii_by_kind},
        "manifest_sha256": hashlib.sha256(manifest_seed.encode("utf-8")).hexdigest(),
    }

    return {
        "asset": asset.name,
        "decision": decision,
        "buyer_readiness_score": readiness,
        "rl_signal_score": rl_signal,
        "price_factor": price_factor,
        "price_factor_breakdown": price_breakdown,
        "size": {
            "total_files": len(asset.files),
            "included_files": len(included),
            "excluded_files": len(excluded),
            "source_files": source_files,
            "test_files": test_files,
            "doc_files": doc_files,
            "total_lines": total_lines,
            "raw_lines": sum(e["content"].count("\n") + (1 if e["content"] else 0)
                             for e in asset.files),
            "source_lines": source_lines,
            "test_lines": test_lines,
            "commits": len(asset.commits),
            "pull_requests": len(asset.pull_requests),
            "issues": len(asset.issues),
            "messages": len(asset.messages),
        },
        "language_mix_lines": dict(language_lines.most_common()),
        "test_ratio": test_ratio,
        "documentation_coverage": doc_coverage,
        "has_readme": has_readme,
        "duplicate_files": duplicate_paths,
        "scan": {
            "secret_count": secret_count,
            "pii_count": pii_count,
            "pii_by_kind": pii_by_kind,
            "finding_paths": finding_paths,
        },
        "license": license_name,
        "license_flags": license_flags,
        "linkage": linkage,
        "completeness": {"score": completeness, "checks": checks},
        "manifest": manifest,
    }
