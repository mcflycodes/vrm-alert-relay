# 0005 Slow provider answers

**Updated:** 2026-12-23
**Status:** Accepted
**Date:** 2026-12-23

## Context

VoIP.ms often takes from two to more than ten seconds to answer `sendSMS`, and sometimes `getSMS`. With the HTTP client's 10-second read timeout, a send that VoIP.ms had accepted timed out, so its outcome was ambiguous. The message id was in the answer that never came, and only an exact id proves delivery, so the lookup ended as unknown. The relay sent again, and the operator received the same SMS two or three times.

ADR 0002 still holds: every failure favours alerting, so a rare duplicate is better than a missed alarm.

## Decision

- **Wait longer for VoIP.ms.** `providers.voipms.response_timeout_seconds` sets the read timeout of the VoIP.ms client, for sends and lookups: 90 seconds by default, 10 to 120 allowed. An answer within that time carries the message id and settles the outcome.
- **The deadline leaves room to connect.** The deadline for the whole request is the setting plus 60 seconds: 150 by default, 180 at most. Name resolution, several connect attempts, the TLS handshake and sending each keep their own short timeout, but together they can exceed the usual 30 seconds. The full response wait is available when connecting and sending take no more than 60 seconds; beyond that, the deadline cuts it short.
- **VoIP.ms only.** VRM, Home Assistant and webhook timeouts are unchanged.
- **The lookup is unchanged.** Only an exact message id counts as delivered. Without one, only a definitive empty result counts as not delivered, and anything else is unknown and retried within the limits of ADR 0002.
- **An attempt interrupted at the retry limit gets one more.** This refines the retry limit in decision 1 of ADR 0002. A delivery found in flight at startup, or when stored state becomes readable again, was interrupted during its attempt, which may not have reached the provider. If that was the last attempt allowed (the first one, with `retries: 0`), the lookup could not tell, and the delivery was given up without a retry, so the alarm could be lost. It is now looked up and, unless confirmed, sent once more.
  - A delivery exceeds the limit by at most one attempt, however often the process is killed: the extra attempt is granted only when the count equals the limit, and it raises the count above it. This relies on storage that records every attempt and can be read back in full; see the accepted risk below.
  - The extra attempt counts against the global cap like any other.
  - A delivery interrupted with attempts left is retried as before.
- **The Compose example allows 210 seconds to stop:** the longest single call, plus writing state.
- **The configuration fingerprint leaves the setting out,** because it covers what decides when and to whom the relay alerts.

## Alternatives considered

- **Recognise a message by its text when its id is unknown** (rejected). A lookup would count a sent message with the same route and text, dated since the first attempt, as delivered. Each of these cases marks an alarm delivered that was never sent, which ADR 0002 rules out:
  - two different alerts can have the same text once each is trimmed to 160 characters;
  - after a restart, one SMS can be claimed by two deliveries with the same text;
  - if the relay's clock moves back, an earlier message looks recent enough;
  - if VoIP.ms does not apply the requested time zone, its dates are hours off, and an earlier message can look recent enough;
  - an attempt made in dry-run mode can later be matched as if it had been a real send.
- **Start no further send once a stop is requested** (rejected). It delays alarms that would otherwise go out before the relay exits, and can lose them if the relay is not started again. It is not needed for safety: deliveries are stored before any send, and each is marked in flight before its call.
- **Send in the background, so a slow call does not hold the poll loop** (deferred). It changes how attempts, the cap and shutdown fit together, which is more risk than this fix should carry.

## Consequences

- An accepted message whose answer arrives within the setting is no longer sent again.
- **A duplicate remains possible** when VoIP.ms takes longer than the setting.
- **Everything waits for a slow call.** Calls are made one at a time inside the poll cycle, so polling, reminders, other messages and health updates wait. Each due message can hold a cycle for up to the call limit (150 seconds by default, 180 at most), or twice that when a retry is looked up first. The backoff, the retry limit and the global cap bound the total.
- **Several slow sends can outlast the stop period.** The process is then killed. Messages not yet sent are sent after the restart, subject to the global cap and the retry limit. The one in progress is looked up, and sent again if it cannot be confirmed, so it may arrive twice. Both of its attempts use a slot in the cap, so with a very small cap a message queued behind it can be held back and counted, as ADR 0002 describes.
- **Accepted risk: partly failing storage can cost an extra text.** A stored outcome beats an interruption inferred from an older copy of the same attempt, with the exceptions below. They all start the same way: the database recorded how an attempt ended, but the journal, which still holds an older record, could not be cleared, and the relay restarts while the database is unreadable. The relay then works from the older record in these cases:
  - The database has not been successfully reloaded when the relay processes the delivery. The relay tries once per run, before it processes the queue, so a database that becomes readable later in the run is too late.
  - The database is successfully reloaded before the relay processes the delivery, but the clock stepped back during the original send. The older record then has the later timestamp and is taken as the newer one.
  - The database is successfully reloaded before the relay processes the delivery, but only after a second restart while it was unreadable, and both copies carry the same timestamp. The second restart no longer knows that the interruption was only inferred, and the tie keeps the copy in memory.

  In the last two cases, a stored outcome that is final (delivered or failed) still wins; only an unknown outcome or one awaiting a retry is lost. The relay may grant the extra attempt again, and if that record is of an earlier attempt, two calls recorded under one attempt number count once against the cap. This takes a storage failure together with a restart. The worst outcome is an extra text. It uses a slot in the cap like any other, so when the cap is nearly full it could hold back a later message, which is then counted in the next summary. ADR 0002 accepts duplicates when storage fails; the provider's own limit is the final backstop.
