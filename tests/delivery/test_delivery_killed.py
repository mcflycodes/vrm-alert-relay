"""A process killed outright during a slow send loses no delivery (ADR 0002, ADR 0005).

Every identifier, number, and message here is fictitious.
"""

from __future__ import annotations

import multiprocessing
import threading
from datetime import timedelta
from itertools import product
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
from delivery_fakes import (
    FailSwitch,
    FakeClock,
    FakeProvider,
    FakeReconcilingProvider,
    event_id,
    flaky_store,
    make_config,
    make_engine,
    rule_note,
)

from vrm_alert_relay.delivery import ReconcileStatus, SendResult, SendStatus
from vrm_alert_relay.state import DeliveryStatus, StateStore

if TYPE_CHECKING:
    from multiprocessing.connection import Connection

    from vrm_alert_relay.config import Recipient, RelayConfig
    from vrm_alert_relay.delivery import DeliveryEngine, Message

WAIT = 60.0
"""Only a bound for a broken test: every wait here ends on an event."""


class BlockedProvider(FakeProvider):
    """Reports that a send has started, and never returns from it."""

    def __init__(self, started: Connection) -> None:
        super().__init__()
        self.started = started

    def send(self, message: Message, recipient: Recipient) -> SendResult:
        self.started.send(message.text)
        threading.Event().wait()
        raise AssertionError("unreachable")


def _relay(state_dir: str, started: Connection, retries: int) -> None:
    engine = make_engine(
        StateStore(Path(state_dir)),
        clock=FakeClock(),
        config=make_config(retries=retries),
        voipms=BlockedProvider(started),
    )
    notes = [rule_note(1, text="first"), rule_note(2, text="second")]
    engine.accept_cycle(rule_states={}, notifications=notes)
    engine.run_due()


@pytest.mark.parametrize("retries", [0, 3])
def test_a_kill_during_a_slow_send_loses_neither_it_nor_the_one_behind_it(
    tmp_path: Path, retries: int
) -> None:
    context = multiprocessing.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)
    process = context.Process(target=_relay, args=(str(tmp_path), sender, retries), daemon=True)
    process.start()
    try:
        assert receiver.poll(WAIT)
        assert receiver.recv() == "first"
    finally:
        process.kill()  # SIGKILL: no handler, no flush, no close.
        process.join(WAIT)
        receiver.close()
        sender.close()
    assert process.exitcode == -9
    process.close()

    provider = FakeReconcilingProvider()  # Its lookup cannot tell.
    config = make_config(retries=retries)
    engine = make_engine(StateStore(tmp_path), clock=FakeClock(), config=config, voipms=provider)
    first = engine.record(event_id(1), "owner_sms")
    second = engine.record(event_id(2), "owner_sms")
    assert first is not None
    assert second is not None
    assert first.status is DeliveryStatus.AMBIGUOUS
    assert second.status is DeliveryStatus.PENDING
    engine.run_due()
    assert len(provider.queries) == 1  # Only the interrupted one is looked up.
    # "first" may now arrive twice; neither is lost.
    assert provider.texts() == ["first", "second"]
    assert engine.health().queued == 0


# Killed during the last allowed attempt ----------------------------------------


AMBIGUOUS = SendResult(SendStatus.AMBIGUOUS)
REFUSED_FOR_NOW = SendResult(SendStatus.FAILED, retryable=True)
BACKOFF = timedelta(minutes=15)
"""At least the longest delay between two attempts."""


class Crash(BaseException):
    """Stands in for the process dying in the middle of a provider call."""


class Relay:
    """One delivery, on state that outlives each process."""

    def __init__(self, state_dir: Path, *outcomes: Any, config: RelayConfig) -> None:
        self.state_dir = state_dir
        self.config = config
        self.clock = FakeClock()
        self.provider = FakeReconcilingProvider()
        self.provider.script(*outcomes)
        self.switch = FailSwitch(only="FROM")
        self.start()
        self.engine.accept_cycle(rule_states={}, notifications=[rule_note(1)])

    def start(self) -> None:
        self.store = flaky_store(self.state_dir, self.switch)
        self.engine: DeliveryEngine = make_engine(
            self.store, clock=self.clock, config=self.config, voipms=self.provider
        )

    def run(self) -> None:
        """One cycle; if the process dies in it, the next one starts."""
        try:
            self.engine.run_due()
        except Crash:
            self.restart()
        self.clock.advance(BACKOFF)

    def restart(self) -> None:
        self.store.close()
        self.start()

    def status(self) -> DeliveryStatus:
        record = self.engine.record(event_id(1), "owner_sms")
        assert record is not None
        return record.status


@pytest.mark.parametrize("retries", [0, 3])
def test_a_kill_during_the_last_allowed_attempt_is_retried_once(
    tmp_path: Path, retries: int
) -> None:
    earlier = [AMBIGUOUS] * retries
    relay = Relay(tmp_path, *earlier, Crash(), config=make_config(retries=retries))
    for _ in range(retries + 1):
        relay.run()
    assert len(relay.provider.sent) == retries + 1
    relay.run()
    assert len(relay.provider.sent) == retries + 2
    assert len(relay.provider.queries) == retries + 1  # The lookup came first.
    assert relay.status() is DeliveryStatus.DELIVERED


def test_a_kill_during_the_extra_attempt_grants_no_other(tmp_path: Path) -> None:
    relay = Relay(tmp_path, *[Crash()] * 10, config=make_config(retries=0))
    for _ in range(6):
        relay.run()
        relay.restart()
    assert len(relay.provider.sent) == 2
    assert relay.status() is DeliveryStatus.FAILED


def test_the_owed_attempt_survives_restarts_before_it_is_made(tmp_path: Path) -> None:
    relay = Relay(tmp_path, Crash(), config=make_config(retries=0))
    relay.run()
    for _ in range(3):
        relay.restart()
    relay.run()
    relay.run()
    assert len(relay.provider.sent) == 2


def test_a_confirmed_last_attempt_is_not_sent_again(tmp_path: Path) -> None:
    relay = Relay(tmp_path, Crash(), config=make_config(retries=0))
    relay.provider.lookups.append(ReconcileStatus.DELIVERED)
    relay.run()
    relay.run()
    assert len(relay.provider.sent) == 1
    assert relay.status() is DeliveryStatus.DELIVERED


def test_the_extra_attempt_uses_a_slot_in_the_cap(tmp_path: Path) -> None:
    relay = Relay(tmp_path, Crash(), config=make_config(retries=0, per_hour=2))
    relay.run()
    relay.engine.accept_cycle(rule_states={}, notifications=[rule_note(2, text="behind")])
    relay.run()
    assert relay.provider.texts() == ["Freezer warming"] * 2
    assert relay.engine.health().sent_last_hour == 2
    assert relay.engine.health().suppressed_pending == 1


def test_the_extra_attempt_is_held_back_when_the_cap_is_full(tmp_path: Path) -> None:
    relay = Relay(tmp_path, Crash(), config=make_config(retries=0, per_hour=1))
    relay.run()
    relay.run()
    assert len(relay.provider.sent) == 1
    assert relay.status() is DeliveryStatus.SUPPRESSED


def test_a_last_attempt_read_only_after_startup_is_retried_too(tmp_path: Path) -> None:
    relay = Relay(tmp_path, Crash(), config=make_config(retries=0, system=()))
    relay.switch.on = False
    with pytest.raises(Crash):
        relay.engine.run_due()
    relay.switch.on = True  # The next process cannot read the database at first.
    relay.restart()
    relay.run()
    assert relay.engine.record(event_id(1), "owner_sms") is None
    relay.switch.on = False
    relay.run()
    assert len(relay.provider.sent) == 2
    assert relay.status() is DeliveryStatus.DELIVERED


@pytest.mark.parametrize(
    "outcomes", list(product([AMBIGUOUS, REFUSED_FOR_NOW, Crash()], repeat=3)), ids=repr
)
def test_only_a_kill_at_the_limit_adds_an_attempt(
    tmp_path: Path, outcomes: tuple[Any, ...]
) -> None:
    """With three attempts allowed, every history ends after three, or after four
    if the process died in the third, even if it keeps dying."""
    relay = Relay(tmp_path, *outcomes, *[Crash()] * 5, config=make_config(retries=2))
    for _ in range(8):
        relay.run()
    assert len(relay.provider.sent) == (4 if isinstance(outcomes[2], Crash) else 3)
    assert relay.status() is DeliveryStatus.FAILED
