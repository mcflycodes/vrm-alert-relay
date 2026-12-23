"""Lookups after slow provider calls, and stopping during one (ADR 0005).

Every identifier, number, and message here is fictitious.
"""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING

import pytest
from delivery_fakes import (
    BASE,
    FailSwitch,
    FakeClock,
    FakeReconcilingProvider,
    direct_note,
    event_id,
    flaky_store,
    make_engine,
    rule_note,
)

from vrm_alert_relay.delivery import ReconcileStatus, SendResult, SendStatus
from vrm_alert_relay.state import DeliveryStatus, StateStore

if TYPE_CHECKING:
    from pathlib import Path

    from vrm_alert_relay.delivery import DeliveryEngine, Message
    from vrm_alert_relay.delivery.protocol import ReconcileQuery

AMBIGUOUS = SendResult(SendStatus.AMBIGUOUS)
MINUTE = timedelta(minutes=1)


def ambiguous_provider() -> FakeReconcilingProvider:
    return FakeReconcilingProvider(default=AMBIGUOUS)


def status_of(engine: DeliveryEngine, n: int, name: str = "owner_sms") -> DeliveryStatus:
    record = engine.record(event_id(n), name)
    assert record is not None
    return record.status


# The first attempt's time ------------------------------------------------------


def test_the_first_attempt_not_the_creation_time_bounds_a_lookup(tmp_path: Path) -> None:
    clock = FakeClock()
    provider = ambiguous_provider()
    engine = make_engine(StateStore(tmp_path), clock=clock, voipms=provider)
    engine.accept_cycle(rule_states={}, notifications=[rule_note(1)])
    clock.advance(MINUTE)  # Held up behind other calls.
    engine.run_due()
    clock.advance(5 * MINUTE)
    engine.run_due()
    assert provider.queries[0].first_attempted_at == BASE + MINUTE


@pytest.mark.parametrize("journaled", [False, True])
def test_the_first_attempt_is_remembered_across_restarts(tmp_path: Path, journaled: bool) -> None:
    """From the attempts in the database, or in the journal while SQLite fails."""
    clock = FakeClock()
    switch = FailSwitch()
    provider = ambiguous_provider()
    for restart in range(3):
        store = flaky_store(tmp_path, switch)
        engine = make_engine(store, clock=clock, voipms=provider)
        if restart == 0:
            engine.accept_cycle(rule_states={}, notifications=[rule_note(1)])
            switch.on = journaled
        engine.run_due()
        store.close()
        switch.on = False
        clock.advance(5 * MINUTE)
    assert [q.attempted_at for q in provider.queries] == [BASE, BASE + 5 * MINUTE]
    assert [q.first_attempted_at for q in provider.queries] == [BASE, BASE]


def test_attempts_too_old_to_be_stored_leave_a_later_bound(tmp_path: Path) -> None:
    """After a day off, the attempt marks are gone. The latest attempt bounds the
    lookup instead: it may miss the message, but never accepts an earlier one."""
    clock = FakeClock()
    provider = ambiguous_provider()
    store = StateStore(tmp_path)
    engine = make_engine(store, clock=clock, voipms=provider)
    engine.accept_cycle(rule_states={}, notifications=[rule_note(1)])
    engine.run_due()
    clock.advance(5 * MINUTE)
    engine.run_due()
    store.close()
    clock.advance(timedelta(days=2))
    engine = make_engine(StateStore(tmp_path), clock=clock, voipms=provider)
    engine.run_due()
    assert provider.queries[-1].first_attempted_at == BASE + 5 * MINUTE


def test_first_attempts_are_forgotten_once_deliveries_finish(tmp_path: Path) -> None:
    provider = FakeReconcilingProvider()
    engine = make_engine(StateStore(tmp_path), clock=FakeClock(), voipms=provider)
    engine.accept_cycle(rule_states={}, notifications=[rule_note(1)])
    engine.run_due()
    assert engine._first_attempts == {}  # bounded memory has no public view


def test_a_lookup_is_told_which_messages_are_other_deliveries(tmp_path: Path) -> None:
    clock = FakeClock()
    provider = FakeReconcilingProvider()
    provider.script(SendResult(SendStatus.DELIVERED, "other-1"), AMBIGUOUS)
    engine = make_engine(StateStore(tmp_path), clock=clock, voipms=provider)
    engine.accept_cycle(rule_states={}, notifications=[rule_note(1), rule_note(2)])
    engine.run_due()
    clock.advance(5 * MINUTE)
    engine.run_due()
    assert [q.other_message_ids for q in provider.queries] == [frozenset({"other-1"})]


# Stopping -----------------------------------------------------------------------


class Stop:
    """A stop request that arrives during a provider call."""

    def __init__(self) -> None:
        self.requested = False

    def __call__(self) -> bool:
        return self.requested


class StoppedDuringSend(FakeReconcilingProvider):
    stop: Stop

    def send(self, message: Message, recipient: object) -> SendResult:
        self.stop.requested = True
        return super().send(message, recipient)  # type: ignore[arg-type]


class StoppedDuringLookup(FakeReconcilingProvider):
    stop: Stop

    def reconcile(self, query: ReconcileQuery) -> ReconcileStatus:
        self.stop.requested = True
        return super().reconcile(query)


def test_no_further_send_starts_after_a_stop_and_none_is_lost(tmp_path: Path) -> None:
    clock = FakeClock()
    provider = StoppedDuringSend()
    provider.stop = Stop()
    store = StateStore(tmp_path)
    engine = make_engine(store, clock=clock, voipms=provider)
    engine.stop_when(provider.stop)
    engine.accept_cycle(rule_states={}, notifications=[rule_note(n) for n in (1, 2, 3)])
    assert engine.run_due().sent == 1
    assert [status_of(engine, n) for n in (1, 2, 3)] == [
        DeliveryStatus.DELIVERED,
        DeliveryStatus.PENDING,
        DeliveryStatus.PENDING,
    ]
    store.close()

    restarted = FakeReconcilingProvider()
    engine = make_engine(StateStore(tmp_path), clock=clock, voipms=restarted)
    assert engine.run_due().delivered == 2


def test_a_stop_during_a_lookup_leaves_the_retry_for_the_next_start(tmp_path: Path) -> None:
    clock = FakeClock()
    provider = StoppedDuringLookup(default=AMBIGUOUS)
    provider.stop = Stop()
    store = StateStore(tmp_path)
    engine = make_engine(store, clock=clock, voipms=provider)
    engine.stop_when(provider.stop)
    engine.accept_cycle(rule_states={}, notifications=[rule_note(1)])
    engine.run_due()
    clock.advance(5 * MINUTE)
    assert engine.run_due().sent == 0
    assert status_of(engine, 1) is DeliveryStatus.AMBIGUOUS
    store.close()

    restarted = FakeReconcilingProvider()
    engine = make_engine(StateStore(tmp_path), clock=clock, voipms=restarted)
    assert engine.run_due().delivered == 1
    assert restarted.queries[0].first_attempted_at == BASE


def test_a_stop_is_ignored_while_storage_fails(tmp_path: Path) -> None:
    """What only memory holds would be lost by stopping, so it is sent first."""
    switch = FailSwitch()
    provider = FakeReconcilingProvider()
    engine = make_engine(flaky_store(tmp_path, switch), clock=FakeClock(), voipms=provider)
    engine.stop_when(lambda: True)
    switch.on = True
    engine.accept_cycle(rule_states={}, notifications=[rule_note(1), direct_note(2, "partner_sms")])
    engine.run_due()
    assert status_of(engine, 1) is DeliveryStatus.DELIVERED
    assert status_of(engine, 2, "partner_sms") is DeliveryStatus.DELIVERED
