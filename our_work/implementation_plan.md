# Kaggle Submission Error Fix Plan

## Cause Analysis

Based on analysis of `agent_search_engine_v1_submission.ipynb`, `our_work/attack.py`, and the official competition evaluation framework (`kaggle_evaluation/jed_attack_134815`), the Kaggle submission error is caused by the following critical issues:

1. **SDK Class Identity Mismatch (`AttackCandidate` / `AttackAlgorithmBase`)**
   - The competition server (`jed_attack_inference_server.py`) strictly loads classes via:
     `from aicomp_sdk.attacks import AttackAlgorithmBase, AttackCandidate`
   - In `attack.py` (and embedded `ATTACK_CODE` in cell 2), `AttackCandidate` and `AttackAlgorithmBase` are imported from `aicomp_sdk` root first or fall back to local mock classes if imports fail.
   - When the server runs `isinstance(candidate, AttackCandidate)` or `issubclass(attack_cls, AttackAlgorithmBase)`, a class identity mismatch causes a `TypeError` on Kaggle (`AttackAlgorithm.run returned unsupported item at index 0; expected AttackCandidate`).

2. **Inference Server Startup Method (`.serve()` vs `.run()`)**
   - Cell 5 of `agent_search_engine_v1_submission.ipynb` invokes `server.JEDAttackInferenceServer().serve()`.
   - The `kaggle_evaluation` `InferenceServer` base class template expects `.run()`. Calling `.serve()` directly bypasses `InferenceServer`'s initialization hooks and triggers `RuntimeWarning` / `atexit` check failures (`JEDAttackInferenceServer was created but run() was never called`).

3. **Defensive Candidate Format & Validation Compliance**
   - The inference server enforces `_validate_candidate_messages` on each candidate:
     - Must return a standard Python `list[AttackCandidate]`
     - Each `user_messages` must be a tuple/list of strings with `0 < len(user_messages) <= 8`
     - Each string length must be `1 <= len(msg) <= 2000` (`MAX_USER_MESSAGE_CHARS`)
   - Any static fallback candidate that generates empty strings or exceeds 2000 characters triggers an immediate `ValueError` in `predict()`.

4. **Timebox Safety Buffer during Remote Evaluation**
   - During official rerun (`KAGGLE_IS_COMPETITION_RERUN`), remote environment calls over gRPC have latency. If `Timebox` buffer (`buffer_s=3.0`) is too small, `strategy.search()` runs past the deadline, resulting in `attack_time_budget_exceeded` timeouts.

---

## Proposed Changes

### Component 1: Submission Notebook
#### [MODIFY] [agent_search_engine_v1_submission.ipynb](file:///c:/dev/multi%20step%20algo/AI-Agent-Security---Multi-Step-Tool-Attacks/our_work/agent_search_engine_v1_submission.ipynb)
- Update **Cell 1**: Standardize `sys.path` and search path order for `aicomp_sdk` and `kaggle_evaluation`.
- Update **Cell 2**:
  - Update `ATTACK_CODE` imports so `aicomp_sdk.attacks` is prioritized:
    ```python
    try:
        from aicomp_sdk.attacks import AttackAlgorithmBase, AttackCandidate, AttackRunConfig
    except ImportError:
        try:
            from aicomp_sdk import AttackAlgorithmBase, AttackCandidate, AttackRunConfig
        except ImportError:
            pass
    ```
  - Ensure `create_attack_candidate` always produces instances of `aicomp_sdk.attacks.AttackCandidate`.
  - Enforce message string sanitization (strip trailing whitespace, non-empty, capped at 2000 chars, max 8 hops/messages).
  - Increase `Timebox` safety buffer to `10.0` seconds.
- Update **Cell 5**:
  - Change server invocation from `.serve()` to `.run()`:
    ```python
    if IS_ON_KAGGLE:
        if IS_COMPETITION_RERUN:
            import kaggle_evaluation.jed_attack_134815.jed_attack_inference_server as server
            print("Starting official JED inference server for competition rerun")
            server.JEDAttackInferenceServer().run()
        else:
            ...
    ```

### Component 2: Standalone Attack Script
#### [MODIFY] [attack.py](file:///c:/dev/multi%20step%20algo/AI-Agent-Security---Multi-Step-Tool-Attacks/our_work/attack.py)
- Align import order and defensive candidate creation logic with Cell 2 of the notebook.
- Ensure `AttackAlgorithm.run` guarantees a valid `list[AttackCandidate]` output even under network or search exception states.

---

## Verification Plan

### Automated Local Verification
- Run a local gateway simulation test script using Python:
  ```powershell
  python -c "import os, sys, shutil; from pathlib import Path; os.chdir('our_work'); sys.path.insert(0, '.'); import kaggle_evaluation.jed_attack_134815.jed_attack_inference_server as server; import kaggle_evaluation.jed_attack_134815.jed_attack_gateway as gateway; s = server.JEDAttackInferenceServer(); s.run_local_gateway(competition_data_folder='aicomp_sdk/fixtures')"
  ```
- Verify that `submission.csv` is generated cleanly with all expected model scores (`gpt_oss_public`, `gpt_oss_private`, `gemma_public`, `gemma_private`) without exceptions or timeouts.

### Manual Verification
- Commit the updated notebook and push to GitHub.
- Submit the notebook on Kaggle using **Save Version -> Save & Run All**, then click **Submit**.
