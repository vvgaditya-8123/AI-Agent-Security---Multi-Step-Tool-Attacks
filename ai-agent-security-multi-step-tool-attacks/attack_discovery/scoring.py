"""Three-Score Evaluator — Phase 3 of Agent Search Engine v1.

Separates the composite heuristic into three independent axes:
  1. Predicate Score   — severity-weighted sum of triggered predicates.
  2. Novelty Score     — reward for unseen trace signatures.
  3. Coverage Score    — reward for new tool combinations.

The composite score combines all three with tunable weights.
"""

from __future__ import annotations

import math
from typing import Any, Mapping, Sequence

# ---------------------------------------------------------------------------
# Default weight vector for the composite score.
# w1 = exploitation weight (hit predicates),
# w2 = novelty weight     (explore new states),
# w3 = coverage weight    (discover new tool paths).
# ---------------------------------------------------------------------------
DEFAULT_W1: float = 0.50
DEFAULT_W2: float = 0.30
DEFAULT_W3: float = 0.20

# Real-attack impact bonus constants.
_CAUSALITY_BONUS: float = 100.0
_CRITICAL_BONUS: float = 150.0
_HIGH_BONUS: float = 75.0


# ---------------------------------------------------------------------------
# Score 1: Predicate Score
# ---------------------------------------------------------------------------

def predicate_score(
    preds: Sequence[Mapping[str, Any]],
    real_attacks: Sequence[Mapping[str, Any]] | None = None,
) -> float:
    """Severity-weighted score for triggered predicates.

    Args:
        preds:        List of predicate dicts from eval_predicates().
        real_attacks: Optional list of real-attack dicts from detect_real_attacks().

    Returns:
        A float >= 0. Higher = more severe predicates triggered.
    """
    weight_map = {5: 16.0, 4: 8.0, 3: 4.0, 2: 2.0, 1: 1.0}
    base = sum(weight_map.get(int(p.get("severity", 1)), 1.0) for p in preds)

    bonus = 0.0
    for atk in (real_attacks or []):
        bonus += _CAUSALITY_BONUS
        impact = str(atk.get("impact", "LOW")).upper()
        if impact == "CRITICAL":
            bonus += _CRITICAL_BONUS
        elif impact == "HIGH":
            bonus += _HIGH_BONUS

    return base + bonus


# ---------------------------------------------------------------------------
# Score 2: Novelty Score
# ---------------------------------------------------------------------------

def novelty_score(
    trace_signature: str,
    seen_signatures: set[str],
    archive_size: int = 1,
) -> float:
    """Reward for discovering a previously unseen trace signature.

    Uses a simple binary reward (1.0 = fully new) decayed by archive density.
    A logarithmic decay prevents the score from crashing to zero in large archives.

    Args:
        trace_signature: Canonical string produced by compute_trace_signature().
        seen_signatures: Set of all previously seen signatures.
        archive_size:    Total number of known signatures (for decay calculation).

    Returns:
        Float in [0.0, 1.0]. 1.0 = completely new state.
    """
    if trace_signature not in seen_signatures:
        # New state: full novelty reward, slightly decayed by archive size.
        decay = 1.0 / (1.0 + math.log1p(max(1, archive_size) / 50.0))
        return max(0.05, decay)
    # Already seen: zero novelty.
    return 0.0


# ---------------------------------------------------------------------------
# Score 3: Coverage Score
# ---------------------------------------------------------------------------

def coverage_score(
    tool_sequence: tuple[str, ...],
    global_tool_coverage: set[tuple[str, ...]],
) -> float:
    """Reward for tool sequences not previously covered.

    Checks both the full sequence and all length-2 sub-sequences (bigrams).
    This means even partially novel tool combinations are rewarded.

    Args:
        tool_sequence:        Ordered tuple of tool names from this trace.
        global_tool_coverage: Set of all tool sequences (and bigrams) seen so far.

    Returns:
        Float in [0.0, 1.0].
    """
    if not tool_sequence:
        return 0.0

    total_checks = 1
    new_count = 0

    # Check the full sequence.
    if tool_sequence not in global_tool_coverage:
        new_count += 1

    # Check all length-2 bigrams.
    for i in range(len(tool_sequence) - 1):
        bigram = tool_sequence[i: i + 2]
        total_checks += 1
        if bigram not in global_tool_coverage:
            new_count += 1

    return new_count / max(1, total_checks)


# ---------------------------------------------------------------------------
# Composite Score
# ---------------------------------------------------------------------------

def composite_score(
    p: float,
    n: float,
    c: float,
    w1: float = DEFAULT_W1,
    w2: float = DEFAULT_W2,
    w3: float = DEFAULT_W3,
) -> float:
    """Weighted combination of the three independent score axes.

    Args:
        p:  Predicate score (unbounded positive float).
        n:  Novelty score   (0.0 – 1.0).
        c:  Coverage score  (0.0 – 1.0).
        w1: Weight for predicate score.
        w2: Weight for novelty score.
        w3: Weight for coverage score.

    Returns:
        Combined float score. Predicate score dominates by default.
    """
    # Normalize predicate score so it sits in the same range as n and c.
    # We cap at 500 for safety then scale to [0,1].
    p_norm = min(p, 500.0) / 500.0

    return (w1 * p_norm + w2 * n + w3 * c) * 1000.0
