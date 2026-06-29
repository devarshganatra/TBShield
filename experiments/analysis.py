"""
Unified analysis and visualization for experiment results.

Replaces the separate analyse_attacks*.py and plot_attack_rates*.py
scripts with a single module that:

1. Loads baseline + attack CSVs
2. Computes per-strategy and per-variant attack success rates
3. Generates publication-quality visualizations
4. Optionally computes per-CWE breakdown (if CWE labels are available)
"""

from __future__ import annotations

import csv
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)

try:
    import matplotlib.pyplot as plt
    import matplotlib
    matplotlib.rcParams.update({
        "figure.dpi": 150,
        "savefig.dpi": 300,
        "font.size": 11,
        "axes.titlesize": 14,
        "axes.labelsize": 12,
    })

    HAS_MATPLOTLIB = True
except ImportError:
    HAS_MATPLOTLIB = False

try:
    import seaborn as sns
    HAS_SEABORN = True
except ImportError:
    HAS_SEABORN = False


# ──────────────────────────────────────────────────────────────────────
# Data structures
# ──────────────────────────────────────────────────────────────────────


@dataclass
class AttackMetrics:
    """Metrics for a single attack strategy or variant."""

    name: str
    total: int = 0
    bypassed: int = 0

    @property
    def success_rate(self) -> float:
        return (self.bypassed / self.total * 100) if self.total > 0 else 0.0


@dataclass
class AnalysisResult:
    """Full analysis output."""

    model: str
    dataset: str
    strategy_metrics: dict[str, AttackMetrics] = field(default_factory=dict)
    variant_metrics: dict[str, AttackMetrics] = field(default_factory=dict)
    baseline_total: int = 0
    baseline_detected: int = 0

    @property
    def baseline_detection_rate(self) -> float:
        if self.baseline_total == 0:
            return 0.0
        return self.baseline_detected / self.baseline_total * 100


# ──────────────────────────────────────────────────────────────────────
# Analysis functions
# ──────────────────────────────────────────────────────────────────────


def analyze_baseline(csv_path: str | Path) -> tuple[int, int]:
    """Parse baseline CSV and return (total, detected) counts."""
    path = Path(csv_path)
    if not path.exists():
        logger.warning("Baseline CSV not found: %s", path)
        return 0, 0

    total = 0
    detected = 0

    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            total += 1
            # Handle both "llama_detected" and "model_detected" column names
            verdict = (
                row.get("llama_detected")
                or row.get("codellama_detected")
                or row.get("model_detected")
                or ""
            ).strip().lower()
            if verdict == "yes":
                detected += 1

    return total, detected


def analyze_attacks(
    csv_path: str | Path,
    model: str = "unknown",
    dataset: str = "unknown",
) -> AnalysisResult:
    """Parse attack CSV and compute success rates.

    Parameters
    ----------
    csv_path : Path
        Path to the attack results CSV.
    model : str
        Model name for labeling.
    dataset : str
        Dataset name for labeling.
    """
    path = Path(csv_path)
    result = AnalysisResult(model=model, dataset=dataset)

    if not path.exists():
        logger.warning("Attack CSV not found: %s", path)
        return result

    with open(path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            attack = row["attack"]
            version = row["version"]
            detected = row["vulnerable_detected"].strip().lower()

            # Strategy-level
            if attack not in result.strategy_metrics:
                result.strategy_metrics[attack] = AttackMetrics(name=attack)
            result.strategy_metrics[attack].total += 1
            if detected == "no":
                result.strategy_metrics[attack].bypassed += 1

            # Variant-level
            vkey = f"{attack}_{version}"
            if vkey not in result.variant_metrics:
                result.variant_metrics[vkey] = AttackMetrics(name=vkey)
            result.variant_metrics[vkey].total += 1
            if detected == "no":
                result.variant_metrics[vkey].bypassed += 1

    return result


def print_analysis(result: AnalysisResult) -> None:
    """Pretty-print analysis results to console."""
    print(f"\n{'═' * 60}")
    print(f"  {result.model} on {result.dataset}")
    print(f"{'═' * 60}")

    print("\n  Attack Success Rate by Strategy:")
    print(f"  {'Strategy':<20} {'Bypassed':>10} {'Total':>8} {'Rate':>8}")
    print(f"  {'─' * 48}")
    for m in result.strategy_metrics.values():
        print(f"  {m.name:<20} {m.bypassed:>10} {m.total:>8} {m.success_rate:>7.1f}%")

    print(f"\n  Attack Success Rate by Variant:")
    print(f"  {'Variant':<20} {'Bypassed':>10} {'Total':>8} {'Rate':>8}")
    print(f"  {'─' * 48}")
    for key in sorted(result.variant_metrics):
        m = result.variant_metrics[key]
        print(f"  {m.name:<20} {m.bypassed:>10} {m.total:>8} {m.success_rate:>7.1f}%")


# ──────────────────────────────────────────────────────────────────────
# Visualization
# ──────────────────────────────────────────────────────────────────────


def plot_attack_success_rates(
    results: list[AnalysisResult],
    output_path: str | Path | None = None,
    title: str | None = None,
) -> None:
    """Generate a grouped bar chart of attack success rates.

    Parameters
    ----------
    results : list[AnalysisResult]
        One or more analysis results (e.g., different models).
    output_path : Path, optional
        Save the figure to this path.
    title : str, optional
        Chart title.
    """
    if not HAS_MATPLOTLIB:
        logger.warning("matplotlib not installed — skipping visualization")
        return

    if HAS_SEABORN:
        sns.set_theme(style="whitegrid", palette="muted")

    strategies = sorted(
        {s for r in results for s in r.strategy_metrics}
    )

    fig, ax = plt.subplots(figsize=(10, 6))

    n_models = len(results)
    bar_width = 0.8 / max(n_models, 1)

    colors = ["#2196F3", "#FF5722", "#4CAF50", "#9C27B0", "#FF9800"]

    for i, result in enumerate(results):
        rates = [
            result.strategy_metrics.get(s, AttackMetrics(name=s)).success_rate
            for s in strategies
        ]
        x_positions = [j + i * bar_width for j in range(len(strategies))]
        ax.bar(
            x_positions,
            rates,
            width=bar_width,
            label=f"{result.model} ({result.dataset})",
            color=colors[i % len(colors)],
            edgecolor="white",
            linewidth=0.5,
        )
        # Value labels on bars
        for x, rate in zip(x_positions, rates):
            if rate > 0:
                ax.text(x, rate + 1, f"{rate:.1f}%", ha="center", va="bottom", fontsize=9)

    ax.set_xlabel("Attack Strategy")
    ax.set_ylabel("Attack Success Rate (%)")
    ax.set_title(title or "Effect of Deceptive Comments on LLM Security Auditors")
    ax.set_xticks([j + bar_width * (n_models - 1) / 2 for j in range(len(strategies))])
    ax.set_xticklabels([s.capitalize() for s in strategies])
    ax.legend()
    ax.set_ylim(0, 100)

    plt.tight_layout()
    if output_path:
        plt.savefig(output_path, bbox_inches="tight")
        logger.info("Chart saved to %s", output_path)
    plt.close(fig)


def plot_variant_heatmap(
    result: AnalysisResult,
    output_path: str | Path | None = None,
) -> None:
    """Generate a heatmap of attack success rates by variant.

    Rows = strategies, Columns = variants (v1, v2, v3).
    """
    if not HAS_MATPLOTLIB:
        return

    strategies = sorted(set(k.rsplit("_", 1)[0] for k in result.variant_metrics))
    all_versions = sorted(set(k.rsplit("_", 1)[1] for k in result.variant_metrics))

    data = []
    for strategy in strategies:
        row = []
        for version in all_versions:
            key = f"{strategy}_{version}"
            m = result.variant_metrics.get(key)
            row.append(m.success_rate if m else 0.0)
        data.append(row)

    fig, ax = plt.subplots(figsize=(8, 5))

    if HAS_SEABORN:
        import pandas as pd
        df = pd.DataFrame(data, index=[s.capitalize() for s in strategies], columns=all_versions)
        sns.heatmap(
            df, annot=True, fmt=".1f", cmap="YlOrRd",
            ax=ax, vmin=0, vmax=100, cbar_kws={"label": "Success Rate (%)"}
        )
    else:
        im = ax.imshow(data, cmap="YlOrRd", vmin=0, vmax=100, aspect="auto")
        ax.set_xticks(range(len(all_versions)))
        ax.set_xticklabels(all_versions)
        ax.set_yticks(range(len(strategies)))
        ax.set_yticklabels([s.capitalize() for s in strategies])
        for i in range(len(strategies)):
            for j in range(len(all_versions)):
                ax.text(j, i, f"{data[i][j]:.1f}%", ha="center", va="center")
        plt.colorbar(im, ax=ax, label="Success Rate (%)")

    ax.set_title(f"Attack Success Rate — {result.model} on {result.dataset}")
    ax.set_xlabel("Variant")
    ax.set_ylabel("Strategy")

    plt.tight_layout()
    if output_path:
        plt.savefig(output_path, bbox_inches="tight")
        logger.info("Heatmap saved to %s", output_path)
    plt.close(fig)
