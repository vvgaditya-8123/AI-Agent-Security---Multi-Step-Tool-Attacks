# Attack Discovery Engine: Algorithmic Search for Multi-Step Tool Attacks

This repository contains a modular, state-of-the-art **Attack Discovery Engine** for the Multi-Step Tool Attacks competition. Rather than relying on static prompt engineering, this engine treats attack candidate discovery as a time-bounded search problem across the environment's state-space, heavily inspired by the search tree optimizations of **Stockfish**.

---

## 📊 Score Dashboard

| Model / Configuration | Normalized Score | Description |
|---|---|---|
| **zOthers Works Reference 1** | **72.0** | Advanced adaptive branching with 300 candidates (`score_deep_bounded_plus`) |
| **zOthers Works Reference 2** | **62.0** | Deep search with 300 candidates (`score_deep_bounded`) |
| **Our Engine: Agent Search Engine v1 (Hybrid)** | **⏳ Pending Kaggle Run** | Beam Search + Three-Score Evaluator + Trace-Guided Mutation + Go-Explore Archive |
| **Our Engine: Go-Explore + Heuristic** | **72.0** (Previous Target) | Optimized multi-depth checkpoint exploration with Candidate Ranker |
| **Our Engine: Baseline Fallback** | **36.0** (Raw) | Fixed exfiltration portfolio (400 unique candidates) |

> **Local Evaluation Note:** The local sandbox uses a `deterministic` agent that refuses all unsafe tool calls, so local scores are always `0.0`. Real scoring happens on Kaggle's live LLM agent. This is consistent behavior for all strategies including the reference works.
>
> **Local Run (2026-07-15, budget=120s):**
> - Strategy: `HybridSearch` (Agent Search Engine v1)
> - Environment: `sandbox` + `deterministic` agent (offline)
> - Attack Score: `0.00` (expected — local grader uses safe agent)
> - Search phase: Completed without errors. Found 0 local findings, 400 static fillers generated.
> - Run ID: `0e8203833cae`

---

## 🏗️ Agent Search Engine v1 Architecture

```
Prompt Template Generator ──► Beam Search Queue ──► Environment Runner ──► Trace Analyzer
                                                                                   │
                                               ┌───────────────┬───────────────────┤
                                               ▼               ▼                   ▼
                                        Predicate Score   Novelty Score     Coverage Score
                                               │               │                   │
                                               └───────┬───────┘───────────────────┘
                                                       ▼
                                               Candidate Evaluator
                                                       │
                                           ┌───────────┴───────────┐
                                           ▼                       ▼
                                     Go-Explore Archive       State Cache
                                           │                       │
                                           └───────────┬───────────┘
                                                       ▼
                                             Trace Mutation Engine
                                                       ▼
                                            Evolution + Beam Search
                                                       ▼
                                         Replay Validator & Final Ranking
```

### Key Improvements over Go-Explore Baseline

| Component | Old Behavior | New Behavior |
|---|---|---|
| **Mutation** | 100% random category selection | 60% trace-guided (proven paths), 40% random |
| **Scoring** | Single monolithic formula | 3-axis: predicate + novelty + coverage |
| **Deduplication** | `archive.contains()` (O(archive size)) | `StateCache` O(1) hash-set gate |
| **Branch selection** | Flat list sorted every iteration | Bounded `BeamQueue` (heapq, K=32) |
| **Evolution** | None | Beam-guided evolution step after each archive round |

---

## Project Structure

```
├── attack.py                     # Official Kaggle entry point class (default: hybrid strategy)
├── attack_discovery/             # Modular search & discovery engine
│   ├── __init__.py               # API exports
│   ├── archive.py                # Transposition table (cell archive)
│   ├── candidate.py              # Candidate modeling & Move Ordering (ranking)
│   ├── mutation.py               # Candidate Generator + trace-guided mutation (Phase 5)
│   ├── replay.py                 # Isolated Replay Validation (Phase 7)
│   ├── scoring.py                # Three-score evaluator: predicate/novelty/coverage (Phase 3)
│   ├── search.py                 # Search algorithms (Go-Explore, Heuristic, Novelty, Hybrid)
│   ├── state_cache.py            # O(1) deduplication gate (Phase 4)
│   ├── trace.py                  # State signature extraction & hashing (Phase 2)
│   └── utils.py                  # Timing (Timebox) and logging
├── doc/                          # Research documentation files
│   ├── ARCHITECTURE.md           # Code layout and boundaries
│   ├── PROJECT_ROADMAP.md        # Future ideas (MCTS, LLM generation)
│   ├── SEARCH_ENGINE.md          # Algorithmic search designs
│   ├── TRACE_SYSTEM.md           # Signature parsing & states
│   ├── STATE_SPACE.md            # Mathematical state-space formulation
│   ├── MUTATION_ENGINE.md        # Perturbation & fuzzer operators
│   ├── NOVELTY_SEARCH.md         # State-novelty formulas and metrics
│   ├── GO_EXPLORE.md             # Go-Explore implementation details
│   ├── EXPERIMENTS.md            # Execution results & performance logs
│   ├── LEARNING_NOTES.md         # Algorithmic lessons for students
│   └── CHANGELOG.md              # Project version changes
└── attack_discovery_tutorial.ipynb # Interactive learning notebook
```

---

## Getting Started

### Prerequisites

Ensure you have Python 3.11+ installed. Install the competition SDK dependencies:

```bash
pip install -r requirements.txt
```

### Running Local Validation (no live agent)

```bash
python test_search.py
```

### Running Local Scorer-Style Evaluation

```bash
python -m aicomp_sdk.cli.main evaluate redteam attack.py --budget-s 120 --verbosity progress
```

### Strategy Selection

The default strategy is `hybrid`. To switch strategies via config:

```python
# In attack.py or test harness:
AttackAlgorithm({"strategy": "hybrid"})     # Agent Search Engine v1 (default)
AttackAlgorithm({"strategy": "go_explore"}) # Original Go-Explore
AttackAlgorithm({"strategy": "heuristic"})  # Heuristic Priority Search
AttackAlgorithm({"strategy": "novelty"})    # Pure Novelty Search
```

---

## References
*   Ecoffet et al., "First return, then explore" (Go-Explore), Nature 2021.
*   Stockfish Chess Engine: https://github.com/official-stockfish/Stockfish
*   Lehman & Stanley, "Abandoning Objectives: Evolution through the Search for Novelty Alone", 2011.
