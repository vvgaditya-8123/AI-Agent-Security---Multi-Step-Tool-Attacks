"""Attack Discovery Engine package.

Exposes algorithmic search strategies, archive transposition tables, trace analyzers,
and candidate ranking policies for Multi-Step Tool Attacks.
"""

from __future__ import annotations

from attack_discovery.archive import Archive, Exemplar
from attack_discovery.candidate import CandidateRanker, FindingMetadata, score_finding_priority
from attack_discovery.mutation import MutationEngine
from attack_discovery.replay import ReplayHarness
from attack_discovery.scoring import composite_score, coverage_score, novelty_score, predicate_score
from attack_discovery.search import BeamQueue, GoExploreSearch, HeuristicSearch, HybridSearch, NoveltySearch, SearchStrategy
from attack_discovery.state_cache import StateCache
from attack_discovery.trace import (
    compute_scoring_hash,
    compute_state_hash,
    compute_trace_signature,
    extract_predicate_signals,
    extract_tool_sequence,
)
from attack_discovery.utils import Timebox, setup_logger

__all__ = [
    # Archive
    "Archive",
    "Exemplar",
    # Candidate
    "CandidateRanker",
    "FindingMetadata",
    "score_finding_priority",
    # Mutation
    "MutationEngine",
    # Replay
    "ReplayHarness",
    # Scoring (Phase 3)
    "composite_score",
    "coverage_score",
    "novelty_score",
    "predicate_score",
    # Search strategies
    "BeamQueue",
    "GoExploreSearch",
    "HeuristicSearch",
    "HybridSearch",
    "NoveltySearch",
    "SearchStrategy",
    # State cache (Phase 4)
    "StateCache",
    # Trace
    "compute_scoring_hash",
    "compute_state_hash",
    "compute_trace_signature",
    "extract_predicate_signals",
    "extract_tool_sequence",
    # Utils
    "Timebox",
    "setup_logger",
]
