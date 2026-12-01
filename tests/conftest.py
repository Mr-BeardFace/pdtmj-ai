"""Global test fixtures — ensure fast_model is always set so tests that
touch the pipeline/strategist/router don't blow up."""
import pytest
import core.config as _cfgmod

_real_load = _cfgmod.load_config


def _patched_load():
    cfg = _real_load()
    if not cfg.get("fast_model"):
        cfg["fast_model"] = "test-fast-model"
    return cfg


@pytest.fixture(autouse=True)
def _ensure_fast_model(monkeypatch):
    """Inject a dummy fast_model when the real config doesn't set one."""
    monkeypatch.setattr(_cfgmod, "load_config", _patched_load)
