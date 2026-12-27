"""Unit test cho config.py và storage.py (DPAPI, policy cache, event queue, idempotency)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from agent.service.config import load_config
from agent.service.storage import AgentStorage, dpapi_decrypt, dpapi_encrypt


def test_load_config_override(tmp_path, monkeypatch):
    cfg_file = tmp_path / "config.json"
    cfg_file.write_text(
        '{"server_url": "https://192.168.1.10:8443/api/v1/", "cert_sha256": "AA:BB:CC"}',
        encoding="utf-8",
    )
    monkeypatch.delenv("OGK_SERVER_URL", raising=False)
    monkeypatch.delenv("OGK_CERT_SHA256", raising=False)

    cfg = load_config(data_dir=tmp_path)
    assert cfg.db_path == tmp_path / "agent.db"
    assert cfg.server_url == "https://192.168.1.10:8443/api/v1"
    assert cfg.cert_sha256 == "aabbcc"


def test_dpapi_and_device_state(tmp_path):
    raw = "super-secret-hmac-key"
    blob = dpapi_encrypt(raw)
    assert blob != raw.encode("utf-8")
    assert dpapi_decrypt(blob) == raw

    with AgentStorage(tmp_path / "agent.db") as store:
        store.save_enrollment(
            device_id="dev_1",
            child_id="ch_1",
            child_name="Minh",
            access_token="acc_1",
            refresh_token="ref_1",
            hmac_secret=raw,
            synced_at="2026-11-24T08:00:00Z",
        )
        state = store.get_device_state()
        assert state is not None
        assert state["access_token"] == "acc_1"
        assert state["hmac_secret"] == raw
        assert state["revoked"] is False

        store.mark_revoked()
        revoked_state = store.get_device_state()
        assert revoked_state["revoked"] is True
        assert revoked_state["access_token"] == ""
        assert revoked_state["refresh_token"] == ""


def test_policy_version_and_offline_expiry(tmp_path):
    with AgentStorage(tmp_path / "agent.db") as store:
        store.save_enrollment("d", "c", "Minh", "a", "r", "h", "2026-11-01T00:00:00Z")
        assert store.save_policy({"policy_id": "p1", "policy_version": 2}, "sig2")
        assert not store.save_policy({"policy_id": "p1", "policy_version": 1}, "sig1")
        assert store.get_policy()["policy_version"] == 2

        now = datetime.now(timezone.utc)
        assert not store.is_offline_expired(now=now, max_days=7)
        assert store.is_offline_expired(now=now + timedelta(days=8), max_days=7)


def test_event_queue_7_fields_batch_and_wipe(tmp_path):
    with AgentStorage(tmp_path / "agent.db") as store:
        with pytest.raises(ValueError):
            store.enqueue_event({"ts": "2026-11-24T08:00:00Z", "type": "unknown"})

        store.enqueue_event(
            {
                "ts": "2026-11-24T08:00:00Z",
                "device_id": "dev_1",
                "child_id": "ch_1",
                "type": "blocked_app",
                "subject": "game.exe",
                "duration_sec": 0,
                "policy_id": "pol_1",
                "extra_url": "https://should-be-dropped.example",
            }
        )
        batch1 = store.peek_event_batch()
        batch2 = store.peek_event_batch()
        assert batch1 is not None and batch2 is not None
        assert batch1[0] == batch2[0]
        assert list(batch1[1][0].keys()) == [
            "ts",
            "device_id",
            "child_id",
            "type",
            "subject",
            "duration_sec",
            "policy_id",
        ]

        assert store.delete_event_batch(batch1[0]) == 1
        assert store.count_events() == 0

        store.enqueue_event(
            {
                "ts": "2026-11-24T08:01:00Z",
                "device_id": "dev_1",
                "child_id": "ch_1",
                "type": "locked",
                "subject": "quota",
                "duration_sec": 60,
                "policy_id": "pol_1",
            }
        )
        store.wipe_cache()
        assert store.count_events() == 0


def test_command_idempotency(tmp_path):
    with AgentStorage(tmp_path / "agent.db") as store:
        assert store.mark_command_applied("cmd_1", "add_time") is True
        assert store.mark_command_applied("cmd_1", "add_time") is False
        assert store.is_command_applied("cmd_1") is True


def test_storage_thread_safety_with_lock(tmp_path):
    import threading

    errors: list[Exception] = []
    with AgentStorage(tmp_path / "agent.db") as store:
        store.save_enrollment("dev_1", "ch_1", "Be An", "acc", "ref", "sec")

        def worker(idx: int) -> None:
            try:
                for i in range(25):
                    store.enqueue_event(
                        {
                            "ts": "2026-12-24T08:00:00Z",
                            "device_id": "dev_1",
                            "child_id": "ch_1",
                            "type": "domain_query",
                            "subject": f"t{idx}-{i}.example",
                            "duration_sec": 0,
                            "policy_id": "pol_1",
                        }
                    )
                    store.add_quota_used(1, "2026-12-24")
                    store.get_device_state()
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(t,)) for t in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert not errors
        assert store.count_events() == 100
        assert store.get_quota_used("2026-12-24") == 100


def test_reenroll_new_device_clears_stale_state_and_reset_all(tmp_path):
    with AgentStorage(tmp_path / "agent.db") as store:
        store.save_enrollment("dev_old", "ch_1", "Be An", "acc1", "ref1", "sec1")
        store.save_policy({"policy_id": "p_old", "policy_version": 5}, "sig5")
        store.add_quota_used(120, "2026-12-27")
        store.mark_command_applied("cmd_old", "lock_now")
        store.enqueue_event(
            {
                "ts": "2026-12-27T08:00:00Z",
                "device_id": "dev_old",
                "child_id": "ch_1",
                "type": "blocked_domain",
                "subject": "tiktok.com",
                "duration_sec": 0,
                "policy_id": "p_old",
            }
        )

        # Re-enroll with a new device_id must clear stale policy/events/commands/quota
        store.save_enrollment("dev_new", "ch_1", "Be An", "acc2", "ref2", "sec2")
        state = store.get_device_state()
        assert state is not None
        assert state["device_id"] == "dev_new"
        assert state["revoked"] is False
        assert store.get_policy() is None
        assert store.count_events() == 0
        assert store.is_command_applied("cmd_old") is False
        assert store.get_quota_used("2026-12-27") == 0
        # Fresh server at policy_version=1 must now be accepted (no downgrade error)
        assert store.save_policy({"policy_id": "p_new", "policy_version": 1}, "sig1")

        # reset_all removes everything cleanly
        store.reset_all()
        assert store.get_device_state() is None
        assert store.get_policy() is None
        assert store.count_events() == 0
