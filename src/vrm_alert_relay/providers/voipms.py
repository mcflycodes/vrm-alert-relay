"""The ``voipms`` provider: SMS through the VoIP.ms REST API.

Every call is one ``POST`` to the configured endpoint (default
``https://voip.ms/api/v1/rest.php``) with a ``multipart/form-data`` body that
carries the API username, API password, method and arguments. Credentials
never appear in a URL, so no URL can leak them; both are also registered with
the log redaction registry when the provider is built. A URL-encoded body is
not used because VoIP.ms answers it as SOAP.

VoIP.ms reports errors as HTTP 200 with a JSON ``status`` other than
``success``, so a message counts as delivered only when ``status`` is exactly
``success``. Statuses known to mean the message was refused are ``FAILED``
(retryable when the cause may be transient); an unrecognised status, an
unreadable body or a failure after the request was sent is ``AMBIGUOUS``.

:meth:`VoipmsSmsProvider.reconcile` looks an ambiguous attempt up with
``getSMS``. With a message ID, only an exact match on it counts as delivered.
A send that timed out has no ID, because the ID was in the answer that never
came. Such a message is recognised by its route, its exact text and its date:
it must not be older than the delivery's first attempt, so an earlier message
with the same text never counts (ADR 0005). A definitive empty result counts
as not delivered, and anything else is unknown, so the engine retries within
its bounds.

VoIP.ms can take well over ten seconds to answer a call it has accepted, so
its client waits as long as ``response_timeout_seconds`` allows; see
:func:`voipms_timeouts`.
"""

from __future__ import annotations

import html
import logging
import re
import unicodedata
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Final

from vrm_alert_relay.config import VoipmsRecipient
from vrm_alert_relay.config.models import DEFAULT_VOIPMS_BASE_URL
from vrm_alert_relay.delivery.protocol import ReconcileStatus, SendResult, SendStatus
from vrm_alert_relay.logs.redaction import SecretRegistry, register_secret
from vrm_alert_relay.net import Endpoint, HttpDecodeError, HttpError, Timeouts
from vrm_alert_relay.providers._display import describe_recipient
from vrm_alert_relay.providers._http import (
    AMBIGUOUS,
    FAILED,
    FAILED_RETRYABLE,
    result_for_error,
)

if TYPE_CHECKING:
    from collections.abc import Mapping

    from vrm_alert_relay.config import PhoneNumber, Recipient, Secret
    from vrm_alert_relay.delivery.protocol import Message, ReconcileQuery
    from vrm_alert_relay.net import SafeHttpClient

__all__ = [
    "MAX_SMS_CHARS",
    "NON_RETRYABLE_STATUSES",
    "RETRYABLE_STATUSES",
    "VoipmsSmsProvider",
    "sms_text",
    "voipms_timeouts",
]

MAX_SMS_CHARS: Final = 160
MAX_RESPONSE_BYTES: Final = 256 * 1024
RECONCILE_LIMIT: Final = 100
"""The most ``getSMS`` records requested, and examined, per lookup."""
RECONCILE_BEFORE: Final = timedelta(days=1)
RECONCILE_AFTER: Final = timedelta(hours=6)
"""Without a message ID, the lookup covers the dates from this long before the
first attempt until this long after the latest. The margins allow for VoIP.ms
filtering by the dates of another time zone; they do not widen what matches."""
CLOCK_SKEW: Final = timedelta(seconds=30)
"""How much earlier than the first attempt a matching record may be dated: room
for the two clocks to differ, and for VoIP.ms's dates being whole seconds."""

NON_RETRYABLE_STATUSES: Final = frozenset(
    {
        "api_not_enabled",
        "invalid_credentials",
        "invalid_did",
        "invalid_dst",
        "invalid_method",
        "ip_not_enabled",
        "missing_credentials",
        "missing_did",
        "missing_dst",
        "missing_message",
        "missing_method",
        "sms_toolong",
    }
)
"""VoIP.ms statuses that mean the message was refused and will be again."""
RETRYABLE_STATUSES: Final = frozenset(
    {"api_limit_exceeded", "limit_reached", "method_maintenance", "sms_failed"}
)
"""VoIP.ms statuses that mean the message was refused for now."""

_TRIM_MARK: Final = "..."
_SUCCESS: Final = "success"
_NO_SMS: Final = "no_sms"
_MESSAGE_ID: Final = re.compile(r"[0-9]{1,20}")
_SENT_TYPE: Final = "0"
_DATE: Final = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}")

_log = logging.getLogger(__name__)


def voipms_timeouts(response_seconds: int) -> Timeouts:
    """Timeouts that wait up to ``response_seconds`` for VoIP.ms to answer a call.

    The deadline for the whole request adds the usual one on top, so the time
    spent connecting and sending never cuts that wait short.
    """
    return Timeouts(read=response_seconds, deadline=Timeouts().deadline + response_seconds)


def sms_text(text: str) -> str:
    """Trim ``text`` to :data:`MAX_SMS_CHARS`, ending in ``...`` when trimmed.

    The marker is ASCII so that trimming alone never forces a non-GSM encoding.
    """
    if len(text) <= MAX_SMS_CHARS:
        return text
    return text[: MAX_SMS_CHARS - len(_TRIM_MARK)].rstrip() + _TRIM_MARK


def _message_id(value: object) -> str | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value >= 0:
        value = str(value)
    if isinstance(value, str) and _MESSAGE_ID.fullmatch(value):
        return value
    return None


def _record_time(value: object) -> datetime | None:
    """A record's ``date``, such as ``2026-01-15 12:00:05``, or ``None`` if it is not one.

    It is in UTC, because every lookup asks for ``timezone=0``.
    """
    if not isinstance(value, str) or not _DATE.fullmatch(value):
        return None
    try:
        return datetime.fromisoformat(value).replace(tzinfo=UTC)
    except ValueError:
        return None


def _same_text(value: object, submitted: str) -> bool:
    """Whether a record's ``message`` is the submitted text.

    The comparison is exact, except that the record may encode the same
    characters as HTML entities (``&deg;``) or in a canonically equivalent
    Unicode form. Nothing else is folded: not case, spacing or lookalikes.
    """
    if not isinstance(value, str):
        return False
    expected = unicodedata.normalize("NFC", submitted)
    return expected in {
        unicodedata.normalize("NFC", value),
        unicodedata.normalize("NFC", html.unescape(value)),
    }


def _status_of(payload: object) -> str | None:
    if isinstance(payload, dict):
        status = payload.get("status")
        if isinstance(status, str):
            return status
    return None


def _known(status: str | None) -> str:
    """The status as logs may show it: response text is never logged as is."""
    if status is None:
        return "missing"
    if status == _SUCCESS or status in NON_RETRYABLE_STATUSES or status in RETRYABLE_STATUSES:
        return status
    return "unrecognized"


class VoipmsSmsProvider:
    """Sends SMS from the configured DID to :class:`VoipmsRecipient` numbers."""

    def __init__(  # noqa: PLR0913  # keyword-only collaborators and settings
        self,
        http: SafeHttpClient,
        *,
        username: Secret,
        password: Secret,
        did: PhoneNumber,
        base_url: str = DEFAULT_VOIPMS_BASE_URL,
        registry: SecretRegistry | None = None,
    ) -> None:
        if http.allow_insecure_http:
            raise ValueError("the VoIP.ms provider requires a client limited to https")  # noqa: TRY003  # message is specific to this check
        self._http = http
        self._endpoint = Endpoint(base_url)
        self._username = username
        self._password = password
        self._did = did
        for value in (username.reveal(), password.reveal()):
            if registry is None:
                register_secret(value)
            else:
                registry.register(value)

    def __repr__(self) -> str:
        return f"VoipmsSmsProvider({self._endpoint.display!r})"

    def _call(self, method: str, arguments: Mapping[str, str]) -> object:
        """POST one API call and return the parsed JSON body."""
        fields = {
            "api_username": self._username.reveal(),
            "api_password": self._password.reveal(),
            "method": method,
            **arguments,
        }
        response = self._http.post(
            self._endpoint, multipart=fields, max_response_bytes=MAX_RESPONSE_BYTES
        )
        return response.json()

    def send(self, message: Message, recipient: Recipient) -> SendResult:
        if not isinstance(recipient, VoipmsRecipient):
            self._log_outcome(message, FAILED, reason="wrong_recipient_type")
            return FAILED
        arguments = {
            "did": self._did.national,
            "dst": recipient.phone.national,
            "message": sms_text(message.text),
        }
        try:
            payload = self._call("sendSMS", arguments)
        except HttpDecodeError:
            result = AMBIGUOUS
            self._log_outcome(message, result, recipient, reason="malformed_response")
            return result
        except HttpError as error:
            result = result_for_error(error)
            self._log_outcome(message, result, recipient, reason=type(error).__name__)
            return result
        status = _status_of(payload)
        if status == _SUCCESS:
            message_id = _message_id(payload.get("sms")) if isinstance(payload, dict) else None
            result = SendResult(SendStatus.DELIVERED, provider_message_id=message_id)
        elif status in NON_RETRYABLE_STATUSES:
            result = FAILED
        elif status in RETRYABLE_STATUSES:
            result = FAILED_RETRYABLE
        else:
            result = AMBIGUOUS
        self._log_outcome(message, result, recipient, reason=_known(status))
        return result

    def reconcile(self, query: ReconcileQuery) -> ReconcileStatus:
        """Look up an ambiguous attempt.

        With a provider message ID, ``DELIVERED`` only when ``getSMS`` returns
        a record with exactly that ID, sent from the DID to this recipient.

        Without one, ``DELIVERED`` only when it returns a message sent from
        the DID to this recipient with exactly the submitted text, dated no
        earlier than the delivery's first attempt (less :data:`CLOCK_SKEW`)
        and not known to be another delivery's. Every attempt submits the
        same text, so a match on an earlier attempt counts too. A definitive
        empty result (``no_sms``) is ``NOT_DELIVERED``.

        Anything else is ``UNKNOWN``.
        """
        recipient = query.recipient
        if not isinstance(recipient, VoipmsRecipient):
            return ReconcileStatus.UNKNOWN
        known_id = _message_id(query.provider_message_id)
        arguments = {
            "did": self._did.national,
            "contact": recipient.phone.national,
            "type": _SENT_TYPE,
            "timezone": "0",
            "limit": str(RECONCILE_LIMIT),
        }
        if known_id is not None:
            arguments["sms"] = known_id
        else:
            latest = query.attempted_at.astimezone(UTC)
            first = (query.first_attempted_at or latest).astimezone(UTC)
            arguments["from"] = (min(first, latest) - RECONCILE_BEFORE).date().isoformat()
            arguments["to"] = (max(first, latest) + RECONCILE_AFTER).date().isoformat()
        try:
            payload = self._call("getSMS", arguments)
        except HttpError:
            return self._log_reconcile(query, ReconcileStatus.UNKNOWN, "lookup_failed")
        status = _status_of(payload)
        if status == _NO_SMS:
            # A message ID came from an accepted send, so its absence is not proof.
            outcome = ReconcileStatus.UNKNOWN if known_id else ReconcileStatus.NOT_DELIVERED
            return self._log_reconcile(query, outcome, "no_sms")
        records = payload.get("sms") if isinstance(payload, dict) else None
        if status != _SUCCESS or not isinstance(records, list):
            return self._log_reconcile(query, ReconcileStatus.UNKNOWN, _known(status))
        if known_id is None:
            return self._log_reconcile(query, *self._find_text(records, recipient, query))
        return self._log_reconcile(query, *self._find_id(records, recipient, known_id))

    def _find_id(
        self, records: list[object], recipient: VoipmsRecipient, known_id: str
    ) -> tuple[ReconcileStatus, str]:
        for record in records[:RECONCILE_LIMIT]:
            if isinstance(record, dict) and _message_id(record.get("id")) == known_id:
                if self._same_route(record, recipient):
                    return ReconcileStatus.DELIVERED, "id_match"
                return ReconcileStatus.UNKNOWN, "id_route_mismatch"
        return ReconcileStatus.UNKNOWN, "id_not_found"

    def _find_text(
        self, records: list[object], recipient: VoipmsRecipient, query: ReconcileQuery
    ) -> tuple[ReconcileStatus, str]:
        if query.first_attempted_at is None:
            return ReconcileStatus.UNKNOWN, "attempt_time_unknown"
        earliest = query.first_attempted_at - CLOCK_SKEW
        submitted = sms_text(query.message.text)
        reason = "text_not_found"
        for record in records[:RECONCILE_LIMIT]:
            if (
                not isinstance(record, dict)
                or not self._same_route(record, recipient)
                or not _same_text(record.get("message"), submitted)
                or _message_id(record.get("id")) in query.other_message_ids
            ):
                continue
            sent_at = _record_time(record.get("date"))
            if sent_at is None:
                reason = "text_undated"
            elif sent_at < earliest:
                reason = "text_too_early"
            else:
                return ReconcileStatus.DELIVERED, "text_match"
        return ReconcileStatus.UNKNOWN, reason

    def _same_route(self, record: Mapping[object, object], recipient: VoipmsRecipient) -> bool:
        """Whether the record is outbound from the DID to the recipient.

        ``did``, ``contact`` and ``type`` must all be present and exact.
        """
        return (
            _digits(record.get("did")) == self._did.national
            and _digits(record.get("contact")) == recipient.phone.national
            and _is_outbound(record.get("type"))
        )

    def _log_outcome(
        self,
        message: Message,
        result: SendResult,
        recipient: VoipmsRecipient | None = None,
        *,
        reason: str,
    ) -> None:
        _log.log(
            logging.INFO if result.status is SendStatus.DELIVERED else logging.WARNING,
            "voip.ms sendSMS %s",
            result.status.value,
            extra={
                "event": f"provider.{result.status.value}",
                "provider": "voipms",
                "delivery_id": message.delivery_id,
                "recipient": None if recipient is None else describe_recipient(recipient),
                "retryable": result.retryable,
                "reason": reason,
            },
        )

    def _log_reconcile(
        self, query: ReconcileQuery, outcome: ReconcileStatus, reason: str
    ) -> ReconcileStatus:
        _log.info(
            "voip.ms getSMS lookup: %s",
            outcome.value,
            extra={
                "event": "provider.reconcile",
                "provider": "voipms",
                "delivery_id": query.message.delivery_id,
                "outcome": outcome.value,
                "reason": reason,
            },
        )
        return outcome


def _digits(value: object) -> str | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value >= 0:
        return str(value)
    return value if isinstance(value, str) and value.isascii() and value.isdigit() else None


def _is_outbound(value: object) -> bool:
    """VoIP.ms ``type``: ``0`` (or ``"0"``) for a sent message. Anything else is not."""
    return value == _SENT_TYPE or (type(value) is int and value == 0)
