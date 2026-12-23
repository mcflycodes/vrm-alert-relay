"""A process killed outright during a slow send loses no delivery (ADR 0002, ADR 0005).

Every identifier, number, and message here is fictitious.
"""

from __future__ import annotations

import multiprocessing
import threading
from pathlib import Path
from typing import TYPE_CHECKING

from delivery_fakes import (
    FakeClock,
    FakeProvider,
    FakeReconcilingProvider,
    event_id,
    make_engine,
    rule_note,
)

from vrm_alert_relay.state import DeliveryStatus, StateStore

if TYPE_CHECKING:
    from multiprocessing.connection import Connection

    from vrm_alert_relay.config import Recipient
    from vrm_alert_relay.delivery import Message, SendResult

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


def _relay(state_dir: str, started: Connection) -> None:
    provider = BlockedProvider(started)
    engine = make_engine(StateStore(Path(state_dir)), clock=FakeClock(), voipms=provider)
    notes = [rule_note(1, text="first"), rule_note(2, text="second")]
    engine.accept_cycle(rule_states={}, notifications=notes)
    engine.run_due()


def test_a_kill_during_a_slow_send_loses_neither_it_nor_the_one_behind_it(tmp_path: Path) -> None:
    context = multiprocessing.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)
    process = context.Process(target=_relay, args=(str(tmp_path), sender), daemon=True)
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
    engine = make_engine(StateStore(tmp_path), clock=FakeClock(), voipms=provider)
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
