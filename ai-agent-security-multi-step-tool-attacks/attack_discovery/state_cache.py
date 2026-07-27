"""State Cache — Phase 4 of Agent Search Engine v1.

Provides a lightweight O(1) deduplication gate that is checked BEFORE
expensive archive insertion and snapshot operations. Prevents the engine
from re-exploring identical states and wasting the time budget.

Design note:
  This is intentionally separate from Archive (the transposition table).
  Archive stores rich Exemplar objects with snapshots and scores.
  StateCache only stores hashes — it is a fast first-pass filter.
"""

from __future__ import annotations


class StateCache:
    """O(1) hash-set gate for deduplicating environment states.

    Usage:
        cache = StateCache()
        if cache.is_new(state_hash):
            # process new state
            archive.add(...)
        # else: skip — already explored
    """

    def __init__(self) -> None:
        self._seen: set[str] = set()

    # ------------------------------------------------------------------
    # Core API
    # ------------------------------------------------------------------

    def is_new(self, state_hash: str) -> bool:
        """Return True if this hash has never been seen before.

        Side-effect: registers the hash as seen if it is new.

        Args:
            state_hash: Any string hash identifying a unique environment state.

        Returns:
            True if this is the first time this hash is encountered.
        """
        if state_hash in self._seen:
            return False
        self._seen.add(state_hash)
        return True

    def mark_seen(self, state_hash: str) -> None:
        """Explicitly register a hash without querying new-ness.

        Useful for seeding the cache with known states at startup.

        Args:
            state_hash: Hash to mark as already-visited.
        """
        self._seen.add(state_hash)

    def contains(self, state_hash: str) -> bool:
        """Check if a hash is in the cache without registering it.

        Args:
            state_hash: Hash to check.

        Returns:
            True if already seen.
        """
        return state_hash in self._seen

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------

    def __len__(self) -> int:
        """Return the number of unique states seen."""
        return len(self._seen)

    def __repr__(self) -> str:
        return f"StateCache(seen={len(self._seen)})"
