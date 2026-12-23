# Running VRM Alert Relay

**Updated:** 2026-12-23

VRM Alert Relay is an unofficial, independent project. It is not affiliated with, sponsored by, or endorsed by Victron Energy.

This page covers the command line, the poll loop, monitoring notifications and the health endpoint. Requirements R1, R10, R18 and R24–R28 in [requirements.md](requirements.md) set the rules; ADR 0002 covers delivery and state storage.

Related pages:

- [configuration.md](configuration.md): every configuration setting, with defaults and limits.
- [deploy-docker.md](deploy-docker.md): deploying with Docker Compose, upgrades, backup, rollback and removal.
- [vrm-credentials.md](vrm-credentials.md): a least-privilege VRM user and token, and tuning for data freshness.
- [voipms.md](voipms.md) and [home-assistant.md](home-assistant.md): setting up those providers.
- [notifications.md](notifications.md): message templates and what each provider sends.

## Command line

```text
vrm-alert-relay run [--config PATH] [--state-dir DIR] [--log-level LEVEL] [--once]
vrm-alert-relay check-config [--config PATH] [--structure-only]
vrm-alert-relay test-notification --recipient NAME [--config PATH] [--state-dir DIR] [--log-level LEVEL]
vrm-alert-relay --version
```

| Setting | Flag | Environment variable | Default |
|---|---|---|---|
| Configuration file | `--config` | `VRM_ALERT_RELAY_CONFIG` | `/etc/vrm-alert-relay/config.yaml` |
| State directory | `--state-dir` | `VRM_ALERT_RELAY_STATE_DIR` | `/var/lib/vrm-alert-relay` |
| Log level (`DEBUG`, `INFO`, `WARNING`, `ERROR`) | `--log-level` | `VRM_ALERT_RELAY_LOG_LEVEL` | `INFO` |

A flag wins over its environment variable. The container image runs `run` by default.

- **`run`** starts the relay. It logs one JSON object per line to standard output, starting with a `service.started` record whose `dry_run` field is `true` unless some provider is live, followed by one `relay.rule_loaded` record per rule (its direction, level names and thresholds, hysteresis and `display_unit`, without recipients). `--once` runs a single poll cycle and exits, which is useful for a first test of a new configuration.

### Applying a configuration change

The relay reads its configuration only at startup, so restart it after every change. With Docker Compose, apply the change with `docker compose up -d --force-recreate`, not `docker compose restart`: a single-file bind mount of `config.yaml` follows the file's original inode, and editors, `sudoedit` and `sed -i` replace the file with a new one, so a restarted container can keep reading the old version ([deploy-docker.md](deploy-docker.md#applying-a-configuration-change)).

`service.started` and the health document carry a `config_fingerprint`: the first 16 hex characters of a SHA-256 over every rule's alerting settings (installation, measurement, direction, levels and thresholds, hysteresis, `clear_after_samples`, `recovery_notify`, cooldown, reminders, `stale_after_minutes`, `stale_notify`, `display_unit` and recipient names) and which providers and sending are enabled. A recipient name with five or more digits counts only by its position (`[#3]`), as `check-config` shows it. Compare the fingerprint before and after a change to confirm the relay loaded the new file. It does not cover settings that decide neither when nor to whom the relay alerts, such as `providers.voipms.response_timeout_seconds`, and it is derived from no phone number, DID, URL, secret or secret file. If it cannot be computed it reads `unavailable`; like every visibility record, it never stops the relay, and a log record that fails to write is dropped rather than delaying a cycle.
- **`check-config`** validates the configuration and the secret files it references, without contacting any service, and prints a report. Recipient names that look like phone numbers (five or more digits) are shown by position, such as `[#3]`, everywhere the relay prints or logs a recipient name. `--structure-only` skips the secret files; its result is never "ready".
- **`test-notification --recipient NAME`** sends one test message to one configured recipient and prints the outcome. It sends only when you run it, goes through the delivery engine like any alert (so the global cap, dry-run routing, attempt records and reconciliation all apply), and sends nothing else that is waiting. While sending is disabled for the recipient's provider, the message is only written to the log. It needs the state directory, so stop the relay first: a running relay holds the directory's lock.

### The state directory

The state directory must be on a local filesystem, owned by the relay user and writable by nobody else (ADR 0002). The image runs as UID and GID 65532 and ships `/var/lib/vrm-alert-relay` owned by `65532:65532` with mode `0700`. [deploy-docker.md](deploy-docker.md#5-the-state-volume) explains the named volume and the bind-mount alternative.

A directory the relay cannot write leaves it running and alerting from memory, with `state_persistence.healthy` false and a storage notice to the system recipients. A directory that group or others can write draws a warning in the log.

Release 0.1.1 upgrades the state database's format (schema version 2) the first time it starts; 0.1.0 cannot read the upgraded database. Take a backup before upgrading so that a [rollback](deploy-docker.md#rollback) is possible.

Release 0.1.3 waits longer for VoIP.ms, so stopping the relay can take longer. In your own copy of the Compose file, raise `stop_grace_period` from `60s` to `210s`. The state database's format is unchanged.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success. `run` stopped normally (also after SIGTERM or SIGINT); `check-config` found no problems; `test-notification` delivered the message (or logged it in dry run). |
| 1 | `test-notification`: the message was not delivered, or its outcome is unknown. The output says which: held back by the global cap, refused by the provider, or awaiting reconciliation or retry. |
| 2 | Invalid command line, including an invalid `VRM_ALERT_RELAY_LOG_LEVEL`. |
| 3 | The configuration, a required secret file or a provider setting is unusable, or `--recipient` names no configured recipient. |
| 4 | Another relay process holds the state directory. |

Every other storage problem (an unreadable, corrupt or unwritable database, an unsafe state path) leaves the relay running and alerting under limits kept in memory, as ADR 0002 requires; health and the logs report it.

## The poll loop

Each cycle:

1. polls every configured installation once (one Diagnostics request each, R1);
2. evaluates every rule with its measurement's sample, or with no sample when there is none, so stale data is still detected;
3. evaluates each installation's monitor (below);
4. renders each event's text from its template and hands the cycle's rule states and notifications to the delivery engine in one transaction;
5. delivers whatever is due.

Each cycle ends with a `relay.cycle` record counting installations fetched and failed, events, queued and sent messages, and `held`: rules whose escalation the cooldown is holding back. A held escalation sends nothing yet, so it is also logged on its own: `relay.escalation_held` names the rule, the level and when the cooldown expires (`cooldown_expires_at`), and `relay.escalation_released` follows when it is sent (`notified: true`) or ends without a message, for example because the value recovered first (`notified: false`).

**Alert latency** depends mostly on the GX device's VRM log interval: the relay can only evaluate samples VRM already has, so a change on site reaches a rule at the first poll after the GX device has logged it. That is usually within one log interval (15 minutes by default) plus one poll interval. A slow send delays the next poll, and so adds to this: up to 150 seconds for each VoIP.ms call that gets no answer, with the default settings ([voipms.md](voipms.md#how-long-to-wait-for-an-answer)). Shorten the log interval on the GX device (**Settings → VRM online portal → Log interval**) for faster alerts; [vrm-credentials.md](vrm-credentials.md#how-fresh-is-the-data) covers the trade-offs and the matching `stale_after_minutes`.

Cycles start the configured `vrm.poll_interval` apart, plus up to 10% random jitter, so never more often than the interval. A long cycle is followed by the next one at once. Messages are sent one at a time inside the cycle, so polling, reminders and health updates wait while a send is waiting for its answer. Each due VoIP.ms message can hold the cycle for up to 150 seconds with the default `providers.voipms.response_timeout_seconds` (180 at its maximum), or twice that when a retry is looked up first. VRM backoff (on errors, 429 `Retry-After`, and the hourly retry after a 401 or 403) is per site and enforced by the VRM adapter: while a site backs off, cycles skip its request but still check staleness, monitoring and pending deliveries.

A failure inside a cycle never stops the relay. An unexpected error from the poll counts as a failed poll of every installation; an error evaluating one rule is retried from fresh rule state (which may repeat an active alert, never lose one); an error rendering a level message falls back to the default text; an error evaluating the installations' monitors skips them for that cycle, logs `relay.monitoring_error`, and shows as `monitoring.last_cycle_failed` in health, while the rules' alerts from the same cycle are still queued and sent. A log handler that fails does not stop a cycle at the monitoring notices, the stale-data records of rules with `stale_notify: false`, the `delivery.suppressed_by_config` records, or the cycle's own summary records: those are dropped if they cannot be written.

A rule that has never had a usable sample reports neither stale data nor its restoration: until its first sample it is not evaluated without one, and acquisition problems are reported by the installation's monitor instead. A fresh installation with VRM unreachable therefore sends only "monitoring degraded". From its first sample on (remembered in the rule's stored state, so across restarts too), a rule reports stale data when its newest sample is older than `stale_after_minutes`, and "data restored" when samples return.

A rule with `stale_notify: false` still detects both, with the same event IDs and stored state, so its escalations, reminders and recoveries are unchanged, but nothing is sent: stale data is logged as a `relay.stale_suppressed` warning and its restoration as `relay.restored_suppressed` at INFO, each with the rule, installation and event ID. Both still count in the `relay.cycle` events, and the health document's `monitoring.stale_rules` counts the rule while its data is stale.

Both opt-outs (`stale_notify: false` and `system_recipients: []`) also apply to messages queued before a restart. Each queued message is stored with what it reports (alarm, reminder, recovery, stale, restored or system). When it is due, a stale or restored message for a rule that now has `stale_notify: false`, or that is no longer configured, and a system message while `system_recipients` is empty, are logged as `delivery.suppressed_by_config` (with the event ID, recipient and what it reports) and not sent. Alarms, reminders and recoveries are never dropped this way. If the check itself fails, the message is sent.

Messages queued by 0.1.0 did not store what they report. A queued rate-limit summary or storage notice is still recognised as a system message and follows `system_recipients`, but a queued rule message is not: it could be an alarm, and the relay does not guess from its text. This is an accepted upgrade limitation: rule messages queued by 0.1.0 and still pending at the upgrade are delivered once, even if they are stale or restored messages that the new configuration only logs. To avoid them, let the queue drain before you upgrade (health shows `delivery.queued: 0`), or keep sending disabled (`sending.enabled: false`) for the first cycle after the upgrade, which writes everything still queued to the log instead, alarms included.

**Shutdown:** SIGTERM or SIGINT lets the cycle in progress finish (its HTTP calls are bounded by timeouts), then the relay stops the health endpoint, writes pending state and closes the state store. The Compose example allows 210 seconds for this (`stop_grace_period`), which covers the longest single VoIP.ms call and writing state, but not several slow sends in one cycle. Unless state storage is failing, a relay killed before it finishes keeps the record of every alert that it had queued, because each is stored before any is sent. Whether each one is then sent after the restart is subject to the global cap and the retry limit, as always. The one that was being sent is looked up first, and sent again if it cannot be confirmed, so it may arrive twice; if that was its last allowed attempt, it gets one more. The interrupted attempt and its retry each use a slot in the cap, so with a very small cap a message queued behind them can be held back, and is then counted in the next summary.

## Monitoring degraded and restored

Each installation has a monitor. Its notifications go to `system_recipients` (or, when that is not set, to every recipient used by a rule; with `system_recipients: []` they are only logged, as `monitoring.degraded` errors and `monitoring.restored` warnings, and shown in health):

- `VRM Alert Relay: monitoring of <installation> is degraded since <time>; alerts may be delayed or missed`
- `VRM Alert Relay: monitoring of <installation> is restored (<time>)`

A poll of an installation **fails** when its Diagnostics could not be fetched (authentication, rate limiting, unavailability, a bad or rejected response), including cycles in which the request is skipped because the installation is still backing off, or when any configured measurement of it produced no usable sample (missing, ambiguous, non-numeric, or with an unusable timestamp). Measurement problems count because a measurement that silently stops reporting is exactly what monitoring must surface.

One bound decides whether a sample is usable: a reading stamped more than 60 seconds after the relay's clock is reported as a future timestamp by the VRM parser, the same limit the rules engine applies, so a skewed GX or host clock shows up as "monitoring degraded" instead of silently suppressing alerts. As a second line of defence, any sample the rules engine still cannot use, a reading older than the rule's newest one (a device clock that jumped back), and a rule that cannot be evaluated at all also count as a failed poll of its installation. Seeing the same reading again, because the device has not logged a new value yet, is normal and does not count.

An installation becomes **degraded**:

- after **2 consecutive failed polls**, so a single failed request does not page anyone;
- at once on an **authentication failure (401, 403) or a rejected request (other 4xx)**, which do not heal by themselves; the adapter retries those hourly.

It is **restored** by the first poll that fetches it with every measurement usable.

One "degraded" goes out per outage and one "restored" when it ends. Both the outage (key `monitoring:<installation>`) and the failure streak behind it (key `monitoring-streak:<installation>`: the count of consecutive failed polls, at most 1,000,000, and the time of the first) are stored, so a restart neither sends "degraded" again, nor forgets to send "restored", nor restarts the count: a restart between the first and second failed poll still reports the outage on the second, with the first failure's time. If the stored streak cannot be read, it counts as one failure already seen, so the next failed poll reports the outage. A new outage that starts within 15 minutes of the last "degraded" is announced only if it is still open when those 15 minutes are up, which bounds a flapping connection. Both notifications count against the global cap like any message.

## Health endpoint

Enable it with `health.enabled: true`. It listens on `health.bind` (default `127.0.0.1`, loopback) and `health.port` (default 8080). `check-config` warns when the address is not loopback. If the port cannot be bound, the relay logs an error and keeps running without it. In a container, loopback is the container's own: [deploy-docker.md](deploy-docker.md#optional-health-endpoint) shows how to check or reach it.

`GET /health` (or `/`) returns a small JSON document, always with status 200: the endpoint is informational, not a gate. `HEAD` returns the headers only, other paths 404, other methods 501. No CORS headers are sent and requests are not logged. The document holds no secrets, recipient names or addresses, installation or site ids, or message text. It is refreshed after every cycle, so while a slow send holds a cycle it still shows the previous one; allow for several minutes before treating an old `last_cycle_at` as a failure. Its `status` is `starting` until the first cycle completes, and never `ok` before then.

```json
{
  "schema": 1,
  "status": "ok",
  "version": "0.1.3",
  "dry_run": true,
  "config_fingerprint": "3f9a1c0b7d2e4a58",
  "started_at": "2026-01-15T12:00:00+00:00",
  "monitoring": {
    "status": "ok",
    "cycles": 42,
    "last_cycle_failed": false,
    "last_cycle_at": "2026-01-15T12:41:03+00:00",
    "last_successful_poll_at": "2026-01-15T12:41:03+00:00",
    "installations": 1,
    "failing_installations": 0,
    "degraded_installations": 0,
    "stale_rules": 0
  },
  "state_persistence": {
    "healthy": true,
    "durable_accounting": true,
    "error": null
  },
  "delivery": {
    "queued": 0,
    "suppressed_pending": 0,
    "suppressed_total": 0,
    "sent_last_hour": 0,
    "sent_last_day": 0,
    "would_send_last_hour": 2,
    "would_send_last_day": 5,
    "would_send_over_cap_total": 0
  }
}
```

| Field | Meaning |
|---|---|
| `status` | `degraded` when the latest cycle failed, any installation is degraded, or state persistence is not healthy and durable; otherwise `starting` until the first cycle completes, then `ok`. |
| `monitoring.cycles` | Cycles completed since the relay started. |
| `monitoring.last_cycle_failed` | Whether the latest cycle stopped with an unexpected error, or could not evaluate the installations' monitors. |
| `dry_run` | `true` when no provider is live. |
| `config_fingerprint` | Identifies the loaded configuration; see [Applying a configuration change](#applying-a-configuration-change). |
| `monitoring.last_successful_poll_at` | The last cycle in which every installation was fetched (measurement problems aside). |
| `monitoring.failing_installations` | Installations whose last poll failed. |
| `monitoring.degraded_installations` | Installations with an open outage. |
| `monitoring.stale_rules` | Rules whose newest sample is older than their `stale_after_minutes`, whether or not they send stale notices. Stale data does not by itself make `status` degraded. |
| `state_persistence.healthy` | False while storage fails, and for the rest of the run after corrupt state was found. |
| `state_persistence.durable_accounting` | False in every ADR 0002 failure mode, when the cap is enforced in memory only. |
| `state_persistence.error` | A short description of the latest storage problem, without file paths. |
| `delivery.suppressed_pending` | Held-back deliveries not yet reported in a summary. |
| `delivery.sent_last_hour`, `sent_last_day` | Real provider calls in the sliding cap windows. |
| `delivery.would_send_*` | Dry-run sends, counted against the cap but never enforced. |
