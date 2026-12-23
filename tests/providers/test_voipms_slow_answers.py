"""The VoIP.ms response wait through the real client and transport, on a fake clock.

Nothing here opens a socket or sleeps. Every identifier is fictitious.
"""

from __future__ import annotations

import socket
from typing import TYPE_CHECKING, Any, cast

import pytest
from provider_helpers import DID, MESSAGE, SMS, VOIPMS_PASSWORD, VOIPMS_URL, VOIPMS_USER, secret

from vrm_alert_relay.delivery.protocol import SendResult, SendStatus
from vrm_alert_relay.logs.redaction import SecretRegistry
from vrm_alert_relay.net import SafeHttpClient
from vrm_alert_relay.net import client as client_module
from vrm_alert_relay.net import transport as transport_module
from vrm_alert_relay.providers import VoipmsSmsProvider
from vrm_alert_relay.providers.voipms import voipms_timeouts

if TYPE_CHECKING:
    from vrm_alert_relay.net.transport import AddressInfo

REAL_SOCKETS = True  # The real transport class, over the fakes below.

DNS_SECONDS = 4.0
CONNECT_SECONDS = 5.0
"""The connect timeout: what each address that does not answer costs."""
DEAD_ADDRESSES = 6
TLS_SECONDS = 4.0
SEND_SECONDS = 9.0
SENDS = 2
PRE_RESPONSE = DNS_SECONDS + DEAD_ADDRESSES * CONNECT_SECONDS + TLS_SECONDS + SENDS * SEND_SECONDS
BODY = b'{"status": "success", "sms": 777}'
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s" % (len(BODY), BODY)


class SlowVoipms:
    """A network on which every step before the response is slow."""

    def __init__(self, answer_after: float) -> None:
        self.now = 1000.0
        self.answer_after = answer_after
        self.sockets = 0
        self.read_waits: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def block(self, seconds: float, timeout: float) -> None:
        self.now += min(seconds, timeout)
        if seconds > timeout:
            raise TimeoutError

    def resolve(self, _host: str, _port: int) -> list[AddressInfo]:
        self.now += DNS_SECONDS
        entry = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.0.2.10", 443))
        return [entry] * (DEAD_ADDRESSES + 1)

    def open(self, _family: int, _kind: int, _proto: int) -> socket.socket:
        self.sockets += 1
        return cast("socket.socket", SlowSocket(self, dead=self.sockets <= DEAD_ADDRESSES))

    def tls(self) -> SlowVoipms:
        return self

    def set_alpn_protocols(self, _protocols: list[str]) -> None:
        pass

    def wrap_socket(self, sock: SlowSocket, server_hostname: str | None = None) -> SlowSocket:
        assert server_hostname is not None
        self.block(TLS_SECONDS, sock.timeout)
        return sock


class SlowSocket:
    def __init__(self, network: SlowVoipms, *, dead: bool) -> None:
        self.network = network
        self.dead = dead
        self.timeout = 0.0
        self.sends = 0
        self.unread = RESPONSE

    def settimeout(self, timeout: float) -> None:
        self.timeout = timeout

    def setsockopt(self, *_option: Any) -> None:
        pass

    def connect(self, _address: object) -> None:
        if self.dead:
            self.network.block(float("inf"), self.timeout)

    def send(self, data: memoryview) -> int:
        self.sends += 1
        if self.sends <= SENDS:
            self.network.block(SEND_SECONDS, self.timeout)
        return len(data)

    def recv(self, max_bytes: int) -> bytes:
        self.network.read_waits.append(self.timeout)
        if self.unread is RESPONSE:
            self.network.block(self.network.answer_after, self.timeout)
        chunk, self.unread = self.unread[:max_bytes], self.unread[max_bytes:]
        return chunk

    def fileno(self) -> int:
        return -1  # Never reused: every test makes one request.

    def close(self) -> None:
        pass


def send(monkeypatch: pytest.MonkeyPatch, network: SlowVoipms, seconds: int) -> SendResult:
    monkeypatch.setattr(client_module, "monotonic", network.monotonic)
    monkeypatch.setattr(transport_module, "monotonic", network.monotonic)
    monkeypatch.setattr(transport_module, "_system_resolver", network.resolve)
    monkeypatch.setattr(transport_module, "_system_socket", network.open)
    monkeypatch.setattr(client_module, "_tls_context", network.tls)
    with SafeHttpClient(timeouts=voipms_timeouts(seconds)) as http:
        provider = VoipmsSmsProvider(
            http,
            username=secret(VOIPMS_USER),
            password=secret(VOIPMS_PASSWORD),
            did=DID,
            base_url=VOIPMS_URL,
            registry=SecretRegistry(),
        )
        return provider.send(MESSAGE, SMS)


@pytest.mark.parametrize("seconds", [10, 90, 120])
def test_a_slow_connection_leaves_the_full_response_wait(
    monkeypatch: pytest.MonkeyPatch, seconds: int
) -> None:
    assert 30 < PRE_RESPONSE < 60  # More than the usual deadline, within the margin.
    network = SlowVoipms(answer_after=seconds - 0.5)
    result = send(monkeypatch, network, seconds)
    assert result == SendResult(SendStatus.DELIVERED, provider_message_id="777")
    assert network.read_waits[0] == seconds
    assert network.now == 1000 + PRE_RESPONSE + seconds - 0.5


def test_no_answer_within_the_wait_is_ambiguous(monkeypatch: pytest.MonkeyPatch) -> None:
    network = SlowVoipms(answer_after=90.5)
    assert send(monkeypatch, network, 90).status is SendStatus.AMBIGUOUS
    assert network.now == 1000 + PRE_RESPONSE + 90
