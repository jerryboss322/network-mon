"""Unit tests for realtime presence, replay and backpressure helpers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.core.exceptions import NotFoundError
from app.realtime.backpressure import (
    BackpressureController,
    BoundedStream,
    DropPolicy,
    merge_decisions,
)
from app.realtime.presence import PresenceState, PresenceTracker
from app.realtime.streams import ReplayBuffer, TopicStreamRegistry


class TestPresence:
    def test_heartbeat_and_list(self) -> None:
        tracker = PresenceTracker()
        tracker.heartbeat("op-1", topics=["alerts"], metadata={"name": "Alice"})
        records = tracker.list()
        assert records[0]["participant_id"] == "op-1"
        assert records[0]["state"] == "online"
        assert tracker.get("op-1") is not None

    def test_topics_accumulate_and_away_state(self) -> None:
        tracker = PresenceTracker()
        tracker.heartbeat("agent-1", kind="agent", topics=["telemetry"])
        tracker.heartbeat("agent-1", kind="agent", topics=["topology"])
        assert set(tracker.get("agent-1").topics) == {"telemetry", "topology"}
        tracker.mark_away("agent-1")
        assert tracker.get("agent-1").state is PresenceState.AWAY

    def test_stale_participants_go_offline(self) -> None:
        tracker = PresenceTracker(stale_after_seconds=10)
        old = datetime.now(timezone.utc) - timedelta(minutes=1)
        tracker.heartbeat("stale", at=old)
        assert tracker.get("stale").state is PresenceState.OFFLINE
        assert tracker.expire() == ["stale"]
        assert tracker.stats()["by_state"]["offline"] == 1

    def test_disconnect(self) -> None:
        tracker = PresenceTracker()
        tracker.heartbeat("op-2")
        assert tracker.disconnect("op-2") is not None
        assert tracker.get("op-2") is None


class TestBackpressure:
    def test_drop_oldest(self) -> None:
        stream = BoundedStream(capacity=2)
        assert stream.enqueue({"i": 1}).accepted
        assert stream.enqueue({"i": 2}).accepted
        decision = stream.enqueue({"i": 3})
        assert decision.accepted and decision.evicted == 1
        assert [item["i"] for item in stream.drain()] == [2, 3]

    def test_drop_newest_and_block(self) -> None:
        newest = BoundedStream(capacity=1, policy=DropPolicy.DROP_NEWEST)
        newest.enqueue({"i": 1})
        assert not newest.enqueue({"i": 2}).accepted
        blocked = BoundedStream(capacity=1, policy="block")
        blocked.enqueue({"i": 1})
        decision = blocked.enqueue({"i": 2})
        assert not decision.accepted and not decision.dropped

    def test_drain_limit_and_stats(self) -> None:
        stream = BoundedStream(capacity=5)
        for i in range(3):
            stream.enqueue({"i": i})
        assert len(stream.drain(limit=2)) == 2
        assert stream.peek() == {"i": 2}
        assert stream.stats()["sent"] == 2

    def test_controller_and_merge(self) -> None:
        controller = BackpressureController(capacity=1)
        decisions = [controller.publish("client-1", {"i": i}) for i in range(3)]
        summary = merge_decisions(decisions)
        assert summary["attempted"] == 3
        assert summary["evicted"] == 2
        controller.remove("client-1")
        assert controller.stats() == {}


class TestStreams:
    def test_replay_from_sequence(self) -> None:
        registry = TopicStreamRegistry(capacity=10)
        registry.publish_many("alerts", [{"n": 1}, {"n": 2}, {"n": 3}])
        assert [item["payload"]["n"] for item in registry.replay("alerts", since=1)] == [2, 3]
        assert len(registry.replay("alerts", since=0, limit=2)) == 2

    def test_buffer_bounds_history(self) -> None:
        buffer = ReplayBuffer("metrics", capacity=2)
        for i in range(5):
            buffer.append({"i": i})
        assert buffer.oldest_sequence == 4
        assert buffer.latest_sequence == 5

    def test_get_event_missing(self) -> None:
        registry = TopicStreamRegistry()
        with pytest.raises(NotFoundError):
            registry.get_event("alerts", 42)

    def test_topics_and_stats(self) -> None:
        registry = TopicStreamRegistry()
        registry.publish("a.b", {"n": 1})
        assert registry.topics() == ["a.b"]
        assert registry.stats()["a.b"]["size"] == 1
