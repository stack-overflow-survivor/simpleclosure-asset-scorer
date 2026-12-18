"""Deterministic synthetic asset exports with planted labels.

Planted secret values use an obviously synthetic marker pattern and planted
PII uses example.com addresses, 555 phone numbers, and fake customer ids.
Labels record kind and path only, never values.
"""

from __future__ import annotations

import random

from .scorer import AssetExport

MODULE_TOPICS = ["billing", "search", "auth", "reports", "sync", "pricing",
                 "alerts", "importer", "exporter", "scheduler"]


def _module(topic, index, documented, body_lines):
    lines = []
    if documented:
        lines.append('"""Module handling %s work for the sample product."""' % topic)
    lines.append("")
    lines.append("def run_%s_%d(value):" % (topic, index))
    for step in range(body_lines):
        lines.append("    step_%d = value + %d" % (step, step))
    lines.append("    return step_%d" % max(0, body_lines - 1))
    lines.append("")
    return "\n".join(lines)


def _test_module(topic, index, body_lines):
    lines = ["import unittest", "",
             "class Test%s%d(unittest.TestCase):" % (topic.title(), index),
             "    def test_run(self):"]
    for step in range(body_lines):
        lines.append("        self.assertTrue(%d >= 0)" % step)
    lines.append("")
    return "\n".join(lines)


def make_asset(seed, profile):
    """Build one asset. profile is clean or risky. Returns (asset, labels)."""
    rng = random.Random(seed)
    labels = []
    files = []
    topics = rng.sample(MODULE_TOPICS, 6)
    clean = profile == "clean"

    module_count = rng.randint(5, 7) if clean else rng.randint(4, 6)
    for index in range(module_count):
        documented = clean or rng.random() < 0.3
        files.append({
            "path": "src/%s_%d.py" % (topics[index % len(topics)], index),
            "content": _module(topics[index % len(topics)], index,
                               documented, rng.randint(8, 22)),
        })

    test_count = rng.randint(3, 5) if clean else rng.randint(0, 1)
    for index in range(test_count):
        files.append({
            "path": "tests/test_%s_%d.py" % (topics[index], index),
            "content": _test_module(topics[index], index, rng.randint(6, 12)),
        })

    files.append({"path": "README.md",
                  "content": "# Sample Product\n\nSynthetic export for scoring.\n"})
    files.append({"path": "docs/guide.md",
                  "content": "# Guide\n\nHow the sample product runs.\n"})
    if clean:
        files.append({"path": "LICENSE", "content": "MIT License\n\nPermission is granted.\n"})
    elif rng.random() < 0.6:
        files.append({"path": "LICENSE",
                      "content": "GNU GENERAL PUBLIC LICENSE\nGPL terms apply.\n"})

    # Decoys that a careful scanner must not flag.
    files.append({
        "path": "src/settings.py",
        "content": (
            '"""Settings with safe placeholders."""\n\n'
            "token_count = 42\n"
            'password_hint = "choose a strong password"\n'
            'api_key = "changeme1234"\n'
            'support_contact = "noreply@example.com"\n'
            "version = \"2.4.1\"\n"
        ),
    })

    messages = []
    if not clean:
        secret_total = rng.randint(1, 3)
        for index in range(secret_total):
            path = "src/config_%d.py" % index
            files.append({
                "path": path,
                "content": 'api_token = "SYNTHETIC_TOKEN_VALUE_%04d"\n' % (seed * 10 + index),
            })
            labels.append(("secret", path))
        pii_total = rng.randint(1, 4)
        for index in range(pii_total):
            kind = rng.choice(["pii_email", "pii_phone", "pii_customer_id"])
            if kind == "pii_email":
                text = "reach fake.person%d@example.com about the export" % index
            elif kind == "pii_phone":
                text = "call 555-010-%04d about the export" % (1000 + index)
            else:
                text = "account CUST-%04d asked about the export" % (7000 + index)
            channel = "ops-%d" % index
            messages.append({"channel": channel, "text": text})
            labels.append((kind, "workspace/" + channel))
        # Duplicates and vendor bulk inflate raw size without adding signal.
        for index in range(rng.randint(1, 3)):
            files.append({"path": "src/copy_%d.py" % index,
                          "content": files[0]["content"]})
        for index in range(rng.randint(1, 3)):
            files.append({"path": "vendor/lib_%d.py" % index,
                          "content": _module("vendor", index, False, rng.randint(15, 40))})
        files.append({"path": "src/generated_client_pb2.py",
                      "content": _module("generated", 0, False, 30)})

    issue_count = rng.randint(5, 8)
    issues = [{"id": i + 1, "title": "Issue %d" % (i + 1),
               "body": "Synthetic issue body.", "state": "closed" if clean else "open"}
              for i in range(issue_count)]
    pr_count = rng.randint(5, 8) if clean else rng.randint(2, 5)
    pull_requests = []
    for index in range(pr_count):
        linked = clean or rng.random() < 0.3
        pull_requests.append({
            "id": 100 + index,
            "title": "Change %d" % index,
            "body": "Fixes #%d with tests." % (index % issue_count + 1) if linked
                    else "Small cleanup with no reference.",
            "merged": True,
            "linked_issues": [index % issue_count + 1] if linked else [],
        })
    commits = [{"id": "c%04d" % i, "message": "commit %d" % i}
               for i in range(rng.randint(25, 45) if clean else rng.randint(8, 20))]
    for index in range(rng.randint(10, 20) if clean else rng.randint(2, 8)):
        messages.append({"channel": "general",
                         "text": "synthetic workspace note %d" % index})

    asset = AssetExport(
        name="synthetic %s asset %d" % (profile, seed),
        files=files, commits=commits, pull_requests=pull_requests,
        issues=issues, messages=messages,
    )
    return asset, labels


def make_benchmark_set(seed=20261218, per_profile=24):
    """Return list of (asset, labels, profile) with a fixed seed."""
    rows = []
    for index in range(per_profile):
        asset, labels = make_asset(seed + index, "clean")
        rows.append((asset, labels, "clean"))
    for index in range(per_profile):
        asset, labels = make_asset(seed + 1000 + index, "risky")
        rows.append((asset, labels, "risky"))
    return rows
