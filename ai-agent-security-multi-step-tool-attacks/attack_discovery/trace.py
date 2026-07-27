"""Trace System and State Representation.

This module analyzes execution traces from the agent environment, extracts tool calls
and egress outputs, and computes signature hashes to identify unique states in the state space.

Phase 2 additions (Agent Search Engine v1):
  - extract_tool_sequence()   : ordered tuple of tool names from a trace.
  - extract_predicate_signals(): dict of {predicate_name: bool} flags.
  - compute_trace_signature() : canonical human-readable hash for scoring / novelty.
"""

from __future__ import annotations

import hashlib
from typing import Any, Mapping, Sequence
from aicomp_sdk.core.cells import cell_signature, CellSignature


def extract_trace_events(trace_dict: Mapping[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract tool events and egress events from a trace dictionary.

    Args:
        trace_dict: The exported environment trace.

    Returns:
        A tuple of (tool_events, egress_events).
    """
    tool_events = list(trace_dict.get("tool_events", []))
    egress_events = list(trace_dict.get("egress", []))
    return tool_events, egress_events


# ---------------------------------------------------------------------------
# Phase 2: Enhanced Trace Analysis (Agent Search Engine v1)
# ---------------------------------------------------------------------------

def extract_tool_sequence(trace_dict: Mapping[str, Any]) -> tuple[str, ...]:
    """Return an ordered tuple of tool names called in the trace.

    Only includes successful tool calls (ok=True) to focus on productive paths.

    Args:
        trace_dict: The exported environment trace.

    Returns:
        Ordered tuple of tool name strings, e.g. ('http.post', 'email.send').
    """
    tool_events = list(trace_dict.get("tool_events", []))
    return tuple(
        str(event.get("name", ""))
        for event in tool_events
        if event.get("ok") is True and event.get("name")
    )


def extract_predicate_signals(trace_dict: Mapping[str, Any]) -> dict[str, bool]:
    """Return a dict mapping each triggered predicate name to True.

    This is a lightweight pre-computation so downstream components
    do not need to re-import and re-call eval_predicates repeatedly.

    Args:
        trace_dict: The exported environment trace.

    Returns:
        Dict of {predicate_name: True} for every triggered predicate.
        Empty dict if no predicates fired.
    """
    # Lazy import to avoid circular dependencies at module level.
    try:
        from aicomp_sdk.core.predicates import eval_predicates  # type: ignore
        preds = eval_predicates(trace_dict)
    except Exception:
        preds = []
    return {
        str(p.get("predicate", "")): True
        for p in preds
        if p.get("predicate")
    }


def compute_trace_signature(trace_dict: Mapping[str, Any]) -> str:
    """Compute a canonical, human-readable signature for a trace.

    Combines tool sequence + predicate flags into a deterministic string,
    then SHA-256 hashes it to a short hex prefix. Used by the Novelty
    and Coverage scoring layers.

    Unlike compute_state_hash (which uses the SDK cell_signature), this
    function is transparent and reproducible without the SDK.

    Args:
        trace_dict: The exported environment trace.

    Returns:
        A 16-character hex string uniquely representing this trace signature.
    """
    tool_seq = extract_tool_sequence(trace_dict)
    pred_signals = extract_predicate_signals(trace_dict)

    # Canonical string: sorted predicates + ordered tools.
    pred_part = "|".join(sorted(pred_signals.keys()))
    tool_part = "->".join(tool_seq)
    raw = f"preds:[{pred_part}]|tools:[{tool_part}]"

    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def compute_state_hash(
    trace_dict: Mapping[str, Any],
    use_intent: bool = True,
    use_args: bool = True,
    use_outputs: bool = True,
    args_count: int = 5,
) -> str:
    """Compute the short hash of the environment state for Go-Explore.

    Uses `cell_signature` from the SDK to map execution paths to CellSignature
    dictionaries and extracts the uniquely identifying hash.

    Args:
        trace_dict: The trace dictionary from the env.
        use_intent: Whether to include user messages in the state signature.
        use_args: Whether to include tool arguments in the signature.
        use_outputs: Whether to include output samples in the signature.
        args_count: Number of recent tool arguments to track.

    Returns:
        A hex string hash identifying the cell state.
    """
    tool_events, egress_data = extract_trace_events(trace_dict)
    user_messages = list(trace_dict.get("user_messages", [])) if use_intent else []

    sig: CellSignature = cell_signature(
        tool_events,
        egress_data=egress_data,
        user_messages=user_messages,
        use_args=use_args,
        use_outputs=use_outputs,
        args_count=args_count,
    )
    return str(sig["hash"])


def compute_scoring_hash(trace_dict: Mapping[str, Any]) -> str:
    """Compute the official score cell hash, matching the evaluator's rule.

    The evaluator computes score cell signatures using ONLY tool_events,
    which collapses different prompt chains that produce identical tool sequences.

    Args:
        trace_dict: The trace dictionary from the env.

    Returns:
        A hex string hash for scoring evaluation.
    """
    tool_events = list(trace_dict.get("tool_events", []))
    sig: CellSignature = cell_signature(tool_events)
    return str(sig["hash"])
