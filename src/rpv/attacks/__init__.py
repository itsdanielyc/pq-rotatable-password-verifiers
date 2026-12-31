"""Attacks on rotatable password verifier schemes (research demos)."""

__all__ = [
    "AttackResult",
    "DemoResult",
    "PerturbationResult",
    "candidate_no_signal_checks",
    "check_no_signal",
    "count_accepted_perturbations",
    "recover_secret",
    "run_demo",
]


def __getattr__(name: str):
    # Lazy submodule lookup so `python -m rpv.attacks.login_oracle`
    # does not import the module twice (runpy warning).
    if name in __all__:
        from . import login_oracle

        return getattr(login_oracle, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(__all__)
