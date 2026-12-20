import pytest

from netra.baseline import Baseline


def test_warmup_then_spikes_among_constant_samples() -> None:
    baseline = Baseline()
    assert baseline.median is None
    for sample in [1e6, 1e6, 1e6, 1e6, 5e6]:
        assert not baseline.observe(sample)
    assert baseline.observe(4e6)
    assert baseline.median == 1e6
    assert not baseline.observe(1e6)
    assert not baseline.observe(1.4e6)
    assert not baseline.observe(0)


def test_noise_and_variability() -> None:
    quiet = Baseline()
    for _ in range(5):
        assert not quiet.observe(0)
    assert not quiet.observe(64_000)
    assert quiet.observe(64_001)

    busy = Baseline()
    for sample in [1e6, 2e6, 3e6, 4e6, 5e6]:
        busy.observe(sample)
    assert not busy.observe(7e6)
    assert busy.observe(30e6)


def test_last_thirty_samples() -> None:
    baseline = Baseline()
    for sample in range(41):
        baseline.observe(sample)
    assert baseline.median == 25.5


@pytest.mark.parametrize("invalid", [-1, float("nan"), float("inf"), -float("inf"), True])
def test_invalid_observations_preserve_history(invalid: float) -> None:
    baseline = Baseline()
    baseline.observe(250_000)
    with pytest.raises(ValueError):
        baseline.observe(invalid)
    assert baseline.median == 250_000
