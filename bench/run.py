"""Benchmark harness for verifier schemes behind rpv.interface.

Usage:
    uv run python bench/run.py [--n 1000] [--out bench/results/benchmark.json]
                               [--repeats 5]

For each scheme we time, with time.perf_counter over repeated batches of
--n records (median per-record time reported): protect, verify (Argon2id
excluded; x values are pre-generated random bytes), KH rotation
(header + tokens), DB rotation (apply), and verify after 10 rotations.
We also report record size and token sizes. Token bytes per rotation is
the number of bytes the KH must send once: identical tokens (ciphertext-
independent schemes) are counted once, per-record tokens are summed.
Argon2id at rpv.hashing.OWASP_MIN is measured separately. Results are
written as JSON (including machine info) and a Markdown table is printed.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import platform
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from rpv.baselines.aes_pepper import AesPepper  # noqa: E402
from rpv.baselines.hmac_pepper import HmacPepper  # noqa: E402
from rpv.baselines.nested import NestedUE  # noqa: E402
from rpv.hashing import OWASP_MIN, argon2id_hash  # noqa: E402
from rpv.interface import X_LEN, RotationNotSupported  # noqa: E402

from rpv.candidates.epoch_slots import EpochSlots  # noqa: E402
from rpv.candidates.mrcv import ModuleRCV  # noqa: E402
from rpv.candidates.rcv import RecomputeVerifier  # noqa: E402
from rpv.lattice.lweue import LWEUE  # noqa: E402

SCHEME_CLASSES = [HmacPepper, AesPepper, NestedUE, LWEUE, EpochSlots, RecomputeVerifier, ModuleRCV]

# LWEUE-based records are about 1 MB each and slow to update, so these schemes
# are measured on fewer records. The cap is recorded in each result.
MAX_RECORDS = {LWEUE: 20, RecomputeVerifier: 8, ModuleRCV: 50}


def _median_ms_per_record(elapsed_batches: list[float], n: int) -> float:
    return statistics.median(elapsed_batches) / n * 1000.0


def _time_batches(fn, repeats: int) -> list[float]:
    fn()  # untimed warm-up batch (caches, lazy initialisation)
    times = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        fn()
        times.append(time.perf_counter() - t0)
    return times


class SanityError(RuntimeError):
    """A scheme stopped verifying honest records; the benchmark must not continue."""


def _spread(elapsed_batches: list[float], n: int) -> list[float]:
    return [min(elapsed_batches) / n * 1000.0, max(elapsed_batches) / n * 1000.0]


def bench_scheme(scheme, n: int, repeats: int) -> dict:
    n = min(n, MAX_RECORDS.get(type(scheme), n))
    users = [(f"user{i}".encode(), os.urandom(X_LEN)) for i in range(n)]
    key = scheme.keygen()

    protect_times = _time_batches(
        lambda: [scheme.protect(key, uid, x) for uid, x in users], repeats
    )
    records = [scheme.protect(key, uid, x) for uid, x in users]
    if not all(scheme.verify(key, uid, x, r) for (uid, x), r in zip(users, records)):
        raise SanityError(f"{scheme.info.name}: fresh records failed to verify")

    verify_times = _time_batches(
        lambda: [scheme.verify(key, uid, x, r) for (uid, x), r in zip(users, records)],
        repeats,
    )

    result: dict = {
        "name": scheme.info.name,
        "class": type(scheme).__name__,
        "info": {
            "ciphertext_independent": scheme.info.ciphertext_independent,
            "post_quantum": scheme.info.post_quantum,
            "integrity": scheme.info.integrity,
            "unidirectional": scheme.info.unidirectional,
            "notes": scheme.info.notes,
        },
        "n_records": n,
        "protect_ms_per_record": _median_ms_per_record(protect_times, n),
        "protect_ms_min_max": _spread(protect_times, n),
        "verify_ms_per_record": _median_ms_per_record(verify_times, n),
        "verify_ms_min_max": _spread(verify_times, n),
        "record_bytes_mean": statistics.fmean(len(r) for r in records),
        "kh_rotation_ms_per_record": None,
        "db_rotation_ms_per_record": None,
        "token_bytes_per_record_mean": None,
        "token_bytes_per_rotation": None,
        "verify_after_10_rotations_ms_per_record": None,
        "rotation_supported": False,
        "error": None,
    }

    new_key = scheme.keygen()
    try:
        def kh_rotate():
            hdrs = [scheme.header(r) for r in records]
            return scheme.tokens(key, new_key, hdrs)

        kh_times = _time_batches(kh_rotate, repeats)
        hdrs = [scheme.header(r) for r in records]
        toks = scheme.tokens(key, new_key, hdrs)
        if len(toks) != n:
            raise RuntimeError(f"tokens() returned {len(toks)} tokens for {n} records")

        db_times = _time_batches(
            lambda: [scheme.apply(t, r) for t, r in zip(toks, records)], repeats
        )
        result["kh_rotation_ms_per_record"] = _median_ms_per_record(kh_times, n)
        result["db_rotation_ms_per_record"] = _median_ms_per_record(db_times, n)
        result["token_bytes_per_record_mean"] = statistics.fmean(len(t) for t in toks)
        # Bytes actually sent once per rotation: identical tokens sent once.
        result["token_bytes_per_rotation"] = sum(len(t) for t in dict.fromkeys(toks))
        result["rotation_supported"] = True

        # Verify cost after 10 successive rotations (fresh records, outside timing).
        # Start from the rotation already made above (key -> new_key), so the
        # epochs stay consecutive for schemes that require it.
        rot_records = [scheme.apply(t, r) for t, r in zip(toks, records)]
        cur_key = new_key
        for _ in range(9):
            nxt_key = scheme.keygen()
            r_hdrs = [scheme.header(r) for r in rot_records]
            r_toks = scheme.tokens(cur_key, nxt_key, r_hdrs)
            rot_records = [scheme.apply(t, r) for t, r in zip(r_toks, rot_records)]
            cur_key = nxt_key
        if not all(
            scheme.verify(cur_key, uid, x, r) for (uid, x), r in zip(users, rot_records)
        ):
            raise SanityError(
                f"{scheme.info.name}: records failed to verify after 10 rotations"
            )
        v10_times = _time_batches(
            lambda: [
                scheme.verify(cur_key, uid, x, r)
                for (uid, x), r in zip(users, rot_records)
            ],
            repeats,
        )
        result["verify_after_10_rotations_ms_per_record"] = _median_ms_per_record(
            v10_times, n
        )
    except SanityError:
        raise  # a broken scheme must fail the run, not become a table footnote
    except RotationNotSupported:
        pass  # honest n/a: this scheme cannot rotate without the password
    except Exception as e:  # e.g. a scheme whose update bound is < 10
        result["error"] = f"{type(e).__name__}: {e}"
    return result


def bench_argon2id(repeats: int = 5) -> dict:
    salt = os.urandom(16)
    times = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        argon2id_hash(b"correct horse battery staple", salt, OWASP_MIN)
        times.append((time.perf_counter() - t0) * 1000.0)
    return {
        "params": {
            "time_cost": OWASP_MIN.time_cost,
            "memory_kib": OWASP_MIN.memory_kib,
            "parallelism": OWASP_MIN.parallelism,
            "output_bytes": X_LEN,
            "label": "OWASP_MIN",
        },
        "repeats": repeats,
        "mean_ms": statistics.fmean(times),
        "median_ms": statistics.median(times),
        "min_ms": min(times),
    }


def _version(dist: str) -> str:
    try:
        return importlib.metadata.version(dist)
    except importlib.metadata.PackageNotFoundError:
        return "unknown"


def machine_info() -> dict:
    uname = platform.uname()
    return {
        "platform": uname.system,
        "platform_release": uname.release,
        "platform_version": uname.version,
        "machine": uname.machine,
        "processor": platform.processor() or uname.processor,
        "cpu_count_logical": os.cpu_count(),
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "libraries": {
            "argon2-cffi": _version("argon2-cffi"),
            "cryptography": _version("cryptography"),
            "numpy": _version("numpy"),
        },
    }


def _fmt(value) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.4f}" if value < 10 else f"{value:.3f}"
    return str(value)


def print_markdown_table(results: list[dict], argon: dict) -> None:
    print()
    print("| Scheme | Records | Protect ms/rec | Verify ms/rec | KH rotate ms/rec | "
          "DB rotate ms/rec | Record B | Token B/rec | Token B/rotation | "
          "Verify after 10 rot ms/rec |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for r in results:
        print(
            f"| {r['name']} "
            f"| {r['n_records']} "
            f"| {_fmt(r['protect_ms_per_record'])} "
            f"| {_fmt(r['verify_ms_per_record'])} "
            f"| {_fmt(r['kh_rotation_ms_per_record'])} "
            f"| {_fmt(r['db_rotation_ms_per_record'])} "
            f"| {_fmt(r['record_bytes_mean'])} "
            f"| {_fmt(r['token_bytes_per_record_mean'])} "
            f"| {_fmt(r['token_bytes_per_rotation'])} "
            f"| {_fmt(r['verify_after_10_rotations_ms_per_record'])} |"
        )
        if r["error"]:
            print(f"<!-- {r['name']}: rotation error: {r['error']} -->")
    print()
    print(f"Argon2id (OWASP_MIN, separate): median {_fmt(argon['median_ms'])} ms "
          f"over {argon['repeats']} hashes (m={argon['params']['memory_kib']} KiB, "
          f"t={argon['params']['time_cost']}, p={argon['params']['parallelism']}).")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--n", type=int, default=1000, help="records per batch (default 1000)")
    ap.add_argument("--out", default="bench/results/benchmark.json",
                    help="JSON output path (default bench/results/benchmark.json)")
    ap.add_argument("--repeats", type=int, default=5,
                    help="timed repetitions per operation, median reported (default 5)")
    args = ap.parse_args(argv)
    if args.n < 1 or args.repeats < 1:
        ap.error("--n and --repeats must be positive")

    argon = bench_argon2id()
    results = [bench_scheme(cls(), args.n, args.repeats) for cls in SCHEME_CLASSES]

    payload = {
        "machine": machine_info(),
        "parameters": {"n_records": args.n, "timing_repeats": args.repeats},
        "methodology": (
            "time.perf_counter over repeated batches of n records; median "
            "per-record time. x values are pre-generated random 32-byte "
            "strings, so Argon2id is excluded from protect/verify timings "
            "and measured separately at OWASP_MIN. KH rotation time "
            "includes header() extraction plus tokens(). Token bytes per "
            "rotation counts each distinct token once (ciphertext-"
            "independent schemes send one token total)."
        ),
        "argon2id": argon,
        "schemes": results,
    }
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    print_markdown_table(results, argon)
    print(f"\nWrote {out_path} (n={args.n}, repeats={args.repeats})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
