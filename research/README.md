# Research: post-quantum rotatable password verifiers

Status page. Newest first.

## Status (2026-12-31)

- **Done:** [01 Novelty and prior art](01-novelty-and-prior-art.md). The
  problem is real. The proposal's section 4 is already industry practice.
  The open gap: a post-quantum, single-token (ciphertext-independent) scheme
  with both integrity and one-way updates. Two independent checks found no
  existing scheme that closes it.
- **Draft:** [02 Threat model and definitions](02-threat-model.md). Its
  findings:
  - Logging in gives an attacker a "plaintext-checking oracle", which the
    standard updatable-encryption security models leave out.
  - Rollback protection needs a small amount of trusted state at the key
    holder.
- **In progress:**
  - Version 1: implementing and benchmarking four schemes.
  - The H1 attack demo.
  - Version 2 candidate design.

## Code

- `src/rpv/`: schemes behind one interface (`interface.py`).
- `tests/test_conformance.py`: the acceptance check every scheme must pass.
- `bench/run.py`: benchmarks.

Run: `uv run pytest -q` and `uv run python bench/run.py --n 1000`.
