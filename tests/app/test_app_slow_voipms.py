"""A VoIP.ms that accepts messages but answers too late, end to end.

Every identifier, number and message here is fictitious.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from app_helpers import CYCLE, DID, OWNER_PHONE, freezer_rule

if TYPE_CHECKING:
    from app_helpers import Harness

TEXT = "Freezer is above -12\N{DEGREE SIGN}C"


@dataclass
class SlowVoipms:
    """Keeps a message log like VoIP.ms's; its answers can arrive too late."""

    harness: Harness
    log: list[dict[str, str]] = field(default_factory=list)

    def record(self, at: datetime, text: str = TEXT) -> None:
        self.log.append(
            {
                "id": str(5000 + len(self.log)),
                "date": at.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S"),
                "type": "0",
                "did": DID,
                "contact": OWNER_PHONE,
                "message": text,
            }
        )

    def accept_then_time_out(self, fields: dict[str, str]) -> Any:
        self.record(self.harness.clock.now, fields["message"])
        self.harness.clock.advance(timedelta(seconds=90))
        raise httpx.ReadTimeout("fictitious")

    def lose(self, _fields: dict[str, str]) -> Any:
        self.harness.clock.advance(timedelta(seconds=90))
        raise httpx.ReadTimeout("fictitious")

    def lookup(self, fields: dict[str, str]) -> Any:
        found = [r for r in self.log if fields["from"] <= r["date"][:10] <= fields["to"]]
        return {"status": "success", "sms": found} if found else {"status": "no_sms"}


@pytest.fixture
def slow(harness: Harness) -> SlowVoipms:
    levels = [{"name": "warning", "threshold": -12, "message": TEXT}]
    harness.write_config(rules=[freezer_rule(levels=levels, recipients=["owner_sms"])])
    harness.vrm.set("tsT", 20, -10)
    return SlowVoipms(harness)


def test_accepted_but_timed_out_message_is_not_sent_again(
    harness: Harness, slow: SlowVoipms
) -> None:
    harness.voipms.sends.append(slow.accept_then_time_out)
    harness.voipms.lookups.append(slow.lookup)
    with harness.service() as service:
        harness.cycle(service, 5)
        assert service.runtime.delivery.health().queued == 0
    assert harness.voipms.methods() == ["sendSMS", "getSMS"]


def test_message_that_never_arrived_is_sent_again(harness: Harness, slow: SlowVoipms) -> None:
    harness.voipms.sends.append(slow.lose)
    harness.voipms.lookups.append(slow.lookup)
    with harness.service() as service:
        harness.cycle(service, 5)
    assert harness.voipms.methods() == ["sendSMS", "getSMS", "sendSMS"]


def test_earlier_message_with_the_same_text_does_not_stop_the_retry(
    harness: Harness, slow: SlowVoipms
) -> None:
    slow.record(harness.clock.now - timedelta(minutes=20))
    harness.voipms.sends.append(slow.lose)
    harness.voipms.lookups.append(slow.lookup)
    with harness.service() as service:
        harness.cycle(service, 5)
    assert harness.voipms.methods() == ["sendSMS", "getSMS", "sendSMS"]


def test_late_lookup_finds_the_message_of_the_first_attempt(
    harness: Harness, slow: SlowVoipms
) -> None:
    """The first attempt arrived, but the lookup after it failed and the second
    attempt was lost: the next lookup must still recognise the first one."""
    harness.voipms.sends.extend([slow.accept_then_time_out, slow.lose])
    harness.voipms.lookups.extend([slow.lose, slow.lookup])
    with harness.service() as service:
        harness.cycle(service, 8)
        assert service.runtime.delivery.health().queued == 0
    assert harness.voipms.methods() == ["sendSMS", "getSMS", "sendSMS", "getSMS"]


@pytest.mark.parametrize("before_midnight", [timedelta(seconds=20), timedelta(minutes=4)])
def test_restart_and_midnight_between_attempt_and_lookup(
    harness: Harness, slow: SlowVoipms, before_midnight: timedelta
) -> None:
    harness.clock.advance(timedelta(days=1) - before_midnight)
    harness.voipms.sends.append(slow.accept_then_time_out)
    harness.voipms.lookups.append(slow.lookup)
    with harness.service() as service:
        service.relay.run_cycle()
    harness.clock.advance(timedelta(minutes=5))
    with harness.service() as service:
        harness.cycle(service, 3)
        assert service.runtime.delivery.health().queued == 0
    assert harness.voipms.methods() == ["sendSMS", "getSMS"]


def test_queued_messages_each_wait_and_none_is_lost_or_repeated(
    harness: Harness, slow: SlowVoipms
) -> None:
    """Several messages, each blocking for the full wait: later cycles start late,
    but every message goes out once."""
    rules = [
        freezer_rule(
            id=f"freezer-{n}",
            levels=[{"name": "warning", "threshold": -12, "message": f"Freezer {n} is warm"}],
            recipients=["owner_sms"],
        )
        for n in range(4)
    ]
    harness.write_config(rules=rules)
    harness.voipms.sends.extend([slow.accept_then_time_out] * 4)
    harness.voipms.lookups.extend([slow.lookup] * 4)
    with harness.service() as service:
        started = harness.clock.now
        harness.cycle(service)
        assert harness.clock.now - started == timedelta(seconds=360) + CYCLE
        harness.cycle(service, 3)
        assert service.runtime.delivery.health().queued == 0
    assert sorted(harness.voipms.texts()) == [f"Freezer {n} is warm" for n in range(4)]
    assert harness.voipms.methods() == ["sendSMS"] * 4 + ["getSMS"] * 4
