# 0005 Slow provider answers

**Updated:** 2026-12-23
**Status:** Accepted
**Date:** 2026-12-23

## Context

VoIP.ms often takes from two to more than ten seconds to answer `sendSMS`, and sometimes `getSMS`. With the HTTP client's 10-second read timeout, a send that VoIP.ms had accepted timed out, so its outcome was ambiguous. The message id was in the answer that never came, and the lookup accepted only an exact id. It therefore always ended as unknown, and the operator received the same SMS two or three times.

The earlier rule treated a record with the same text as unknown, because an earlier, distinct message with that text could not be told apart. ADR 0002 still holds: every failure favours alerting, so a rare duplicate is better than a missed alarm.

## Decision

This refines decision 2 of ADR 0002, "reconcile before retry". Everything else there is unchanged.

1. **Wait longer for VoIP.ms.** `providers.voipms.response_timeout_seconds` sets the read timeout of the VoIP.ms client: 90 seconds by default, 10 to 120 allowed. The deadline for the whole request is that value plus the usual 30 seconds, so connecting and sending cannot cut the wait short. Connect timeouts, and every other client, are unchanged.
2. **Recognise a message without its id.** A lookup without an id counts a message as delivered when VoIP.ms returns a sent message from the DID to the recipient, with exactly the submitted text, dated at or after the delivery's first attempt. This reverses the earlier rule; the time bound is what makes it safe.
   - **The first attempt, not the latest,** because any attempt may have been the one accepted, and all submit the same text.
   - **Not the record's creation time.** A message can wait behind others after it is created, and the same text from another delivery could be sent meanwhile.
   - **Where it comes from:** the attempt records that already count against the cap, in the database or the journal, so it survives a restart without a schema change. They are kept for 24 hours. If the first is gone, the earliest one left, or else the latest attempt, is the bound. Both are later than the truth, so they can cause a duplicate but never hide a missed alarm. With no attempt time at all, no text counts.
   - **Clock differences:** a record may be dated up to 30 seconds before the first attempt.
   - **Another delivery's message never counts.** Two rules can send the same text within those 30 seconds, so ids known to belong to other deliveries are excluded.
   - **Text comparison** decodes HTML entities in the record and applies Unicode canonical composition (NFC) to both sides. Nothing looser: no case, spacing or lookalike folding.
   - **Dates** are read as UTC, which the lookup asks for (`timezone=0`). A record without a well-formed date never counts.
3. **A stop request starts no further send.** Once the relay is asked to stop, the call in progress finishes and everything still due stays stored for the next start. If storage is failing, the relay sends what is due first, because only memory holds it. The Compose example allows 180 seconds to stop: one call at the highest setting takes at most 150, and the rest is for writing state.

## Alternatives considered

- **Only raise the timeout** (rejected). It makes duplicates rarer, but any call slower than the timeout still duplicates.
- **Store the first attempt's time in the delivery record** (rejected). It needs a schema change, after which 0.1.2 could not read the database, for a value the attempt records already hold.
- **Send in the background, so a slow call does not hold the poll loop** (deferred). It changes how attempts, the cap and shutdown fit together, which is more risk than this fix should carry.

## Consequences

- An accepted message whose answer is lost is no longer sent again, if the lookup answers.
- **Polling waits for slow calls.** Calls are made one at a time inside the poll cycle. While VoIP.ms does not answer at all, each due message can hold the loop for a lookup and a retry, about three minutes at the default, and other recipients and new readings wait. The backoff, the retry limit and the global cap bound this.
- The configuration fingerprint leaves the new setting out: it covers what decides when and to whom the relay alerts.

## Accepted risks

- **Two deliveries with the same text, both without an id.** If two such sends to one recipient both time out and only one was accepted, both can match that one message. The recipient has then received the text once instead of twice.
- **A wrong clock.** If the relay's clock is behind, an earlier message with the same text can look recent enough to match. If it is more than 30 seconds ahead, its own message looks too early, which causes a duplicate.
- **VoIP.ms's record format.** The lookup depends on VoIP.ms applying `timezone=0` and returning the text it was given. If it does not, nothing matches and the message is retried, as before.
