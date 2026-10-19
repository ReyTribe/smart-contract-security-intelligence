import pytest

from scsi.audit import usage


def test_records_and_summary(tmp_path):
    usage.add(tmp_path, "investigate", "oracle", 1000, 60_000)
    usage.add(tmp_path, "investigate", "nft", 500, 30_000, status="stopped")
    usage.add(tmp_path, "prove", "VLT-H1", 2000, 3_600_000)
    s = usage.summary(usage.load(tmp_path))
    assert s["agents"] == 3 and s["tokens"] == 3500 and s["failed_or_stopped"] == 1
    assert s["by_stage"]["investigate"] == {"agents": 2, "tokens": 1500, "duration_ms": 90_000}
    assert s["agent_hours"] == 1.02  # 3,690,000 ms
    with pytest.raises(ValueError):
        usage.add(tmp_path, "lunch", "x", 1, 1)
