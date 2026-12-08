"""The O(n) Sentinel rules must be output-identical to the O(n²) reference rules."""
import random
import time
from datetime import datetime, timedelta, timezone

import pytest

from ..framework.sentinel import Sentinel

RULES = ("_port_scan_rule", "_traffic_spike_rule", "_failed_conn_rule")
T0 = datetime(2017, 7, 7, 12, 0, tzinfo=timezone.utc)


def _records(rng: random.Random, n: int) -> list[dict]:
    t, out = 0, []
    port_pool = rng.choice([5, 15, 40, 1000])
    # Density profiles from idle to flood; integer gaps hit window edges exactly.
    gaps = rng.choice([[0, 0, 1, 1, 2, 5, 11, 31], [0] * 12 + [1], [0] * 3 + [1], [0, 1, 1, 2]])
    for _ in range(n):
        t += rng.choice(gaps)
        out.append({
            "timestamp": (T0 + timedelta(seconds=t)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "src_ip": "10.0.0.1",
            "dst_port": rng.randrange(port_pool),
            "status": rng.choice(["SYN", "RST", "OTHER", "SYN-ACK", "fin"]),
        })
    return out


def _run(rule, records):
    counter = iter(range(10**9))
    ev = rule("10.0.0.1", records, lambda: f"evt_{next(counter)}")
    return None if ev is None else ev.__dict__


@pytest.mark.parametrize("seed", range(400))
def test_fast_rules_match_reference(seed):
    rng = random.Random(seed)
    records = _records(rng, rng.choice([0, 1, 15, 60, 150, 400]))
    s = Sentinel()
    for name in RULES:
        assert _run(getattr(s, name), records) == _run(getattr(s, name + "_ref"), records), name


def test_random_cases_exercise_every_rule():
    # Guards against a vacuous equivalence test where nothing ever fires.
    s, fired = Sentinel(), dict.fromkeys(RULES, 0)
    for seed in range(400):
        rng = random.Random(seed)
        records = _records(rng, rng.choice([0, 1, 15, 60, 150, 400]))
        for name in RULES:
            fired[name] += _run(getattr(s, name), records) is not None
    assert all(v >= 20 for v in fired.values()), fired


@pytest.mark.parametrize("seed", range(100))
def test_fast_rules_match_reference_custom_thresholds(seed):
    rng = random.Random(10_000 + seed)
    records = _records(rng, rng.choice([60, 150, 400]))
    s = Sentinel(port_scan_ports=rng.randint(1, 30), spike_records=rng.randint(5, 200),
                 failed_records=rng.randint(2, 60))
    for name in RULES:
        assert _run(getattr(s, name), records) == _run(getattr(s, name + "_ref"), records), name


def test_unsorted_input_falls_back_to_reference():
    rng = random.Random(1)
    records = _records(rng, 200)
    rng.shuffle(records)
    s = Sentinel()
    for name in RULES:
        assert _run(getattr(s, name), records) == _run(getattr(s, name + "_ref"), records)


def test_fast_rules_are_linear_on_dense_flood():
    # 20k records inside one 10 s window: the reference is ~2·10⁸ steps.
    records = [{"timestamp": "2017-07-07T12:00:00Z", "src_ip": "10.0.0.1",
                "dst_port": 80, "status": "OTHER"}] * 20_000
    start = time.perf_counter()
    for name in RULES:
        getattr(Sentinel(), name)("10.0.0.1", records, lambda: "e")
    assert time.perf_counter() - start < 2.0
