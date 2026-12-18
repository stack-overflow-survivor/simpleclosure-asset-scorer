"""Scores codebase and workspace assets for quality risk and buyer readiness."""

from .scorer import AssetExport, DEFAULT_BUYER_SPEC, scan_text, score_asset
from .synthetic import make_asset, make_benchmark_set

__all__ = [
    "AssetExport",
    "DEFAULT_BUYER_SPEC",
    "make_asset",
    "make_benchmark_set",
    "scan_text",
    "score_asset",
]
