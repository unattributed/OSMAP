# Logging And Error Model

## Purpose

This document records the WP2 logging and error-handling baseline for the early
OSMAP prototype.

The goal is to establish useful operator diagnostics without adding a large
logging framework or leaking sensitive details.

## Logging Objectives

The current logging model is designed to:

- provide stable startup diagnostics
- keep event shape explicit and reviewable
- support later expansion into auth, session, HTTP, mailbox, and submission
  audit events
- remain dependency-light

## Current Event Shape

The bootstrap logger emits structured text lines containing:

- `ts`, a quoted UTC RFC3339 timestamp such as
  `2026-06-13T04:18:22Z`
- `ts_unix`, the same event time as Unix epoch seconds for machine parsing
- level
- category
- action
- message
- bounded key/value fields

This is intentionally simple. It is readable in a terminal and still structured
enough for later processing.

## Operator Log Files

The OpenBSD service artifacts route daemon stdout and stderr into
operator-visible application logs under `/var/log/osmap`:

- `/var/log/osmap/serve.log`
- `/var/log/osmap/mailbox-helper.log`

Those files carry the structured runtime events emitted by the web runtime and
the mailbox helper. The `/var/lib/osmap/...` and `/var/lib/osmap-helper/...`
trees remain application state boundaries for sessions, settings, audit/cache
state, helper sockets, and similar runtime data. They are not the primary
operator log destination.

The private `osmap_admin_service` and `osmap_admin_web` rc scripts use OpenBSD
`daemon_logger=daemon.info`. Their separate syslog tags and fixed application
event codes appear in `/var/log/daemon`, which the host already rotates. Verify
both tags after each deployment or restart. An empty log or `rcctl check` alone
does not prove capture: inspect the running process output descriptors and cause
a safe private request. Do not copy raw admin logs to public release evidence.

The admin service records an operation name, result class, validated source IP,
response-write outcome and duration for every accepted RPC. It also retains
fixed error codes for peer/frame, SQL, socket and response failures. The admin
web process records a fixed route class, method, validated proxy-reported source IP,
HTTP status, response-write outcome and duration; dynamic account paths,
queries, other headers, bodies, cookies, factors and bearer values are never
included. A web 503 and a service
`unavailable` result can be compared by time and operation, but these lines are
not a guaranteed cross-process request trace. The private nginx admin location
overwrites `X-Real-IP` with `$remote_addr` and clears generic forwarding headers;
verify that live include before using this field for attribution. A
`response_write=ok` field means the local write completed, not that the browser
received the response. The protected operation journal remains the source for
mailbox creation details.

The public Nginx edge that fronts `OSMAP_RUN_MODE=serve` has a separate log
boundary from private/WireGuard mail and operator applications:

- public OSMAP edge: `/var/log/nginx/osmap.public.access.log`
- public OSMAP edge errors: `/var/log/nginx/osmap.public.error.log`
- private/control-plane edge: `/var/log/nginx/mail.private.access.log`
- private/control-plane errors: `/var/log/nginx/mail.private.error.log`

Do not collapse these into a single `mail.access.log`/`mail.error.log` pair.
Incident review needs to answer whether an event came from the Internet-facing
OSMAP route or from a private operator/admin path.

## Diagnosing a password service exit

The matching `osmap_account_password` rc script sets
`OSMAP_ACCOUNT_DIAGNOSTICS=1` for the foreground service. The script checks
the root-owned, single-link mode 0600 destination
`/var/log/osmap-account-password.log` before starting it. Keep this privileged
log separate from the web logs. A binary update alone on an older rc script
does not enable the new records. The fixed observer and the explicit metadata
diagnostic command retain their existing output contracts.

Read the log locally as an administrator. A first look at the most recent
structured events on the affected host can use the following commands.

```sh
hostname
date -u
doas rcctl check osmap_account_password
doas tail -n 200 /var/log/osmap-account-password.log | grep '^ts='
```

An agent can parse the structured lines as quoted key/value pairs with
`shlex.split` and split each token on the first equals sign. Select
`service=osmap_account_password`. Preserve file order for equal timestamps.
Use UTC `ts`, numeric `ts_unix` and monotonic `uptime_ms` within a run.
Legacy lines coexist with these records. Do not count them as extra incidents.

| Action | How to interpret it |
| --- | --- |
| `starting`, `accept_loop_started` | The second record follows socket binding and confinement. Confirm the intended operation separately. |
| `startup_failed` | Use the stage and metadata detail. An unknown suffix with no detail means the failing path supplied no finer category. Look for a preceding check failure. |
| `check_failed` | Inspect the stage, check and reason. For protected directory identity changes, compare the first changed attribute against recent ownership, permissions or installation changes. The witness index is local to the captured directory set. File indexes 0, 1 and 2 denote configuration, mutation key and session proof key respectively. Do not print their contents. |
| `retry_recovered` | The first directory check missed its deadline and the single bounded retry passed. Check scheduling and I/O pressure if this recurs. An identity change never triggers a retry. |
| `service_loop_guard` | The service is leaving its accept loop. Check the immediately preceding observation and whether a stop was requested. Preserve this evidence before restarting. |
| `request_failed` | One request failed. Counts are cumulative per endpoint and error in one run. Events are sampled at counts 1, 2, 4, 8 and so on. A gap in samples cannot establish recovery. |
| `transaction_failed` | Inspect the stage and outcome before deciding whether any write took effect. Never repeat a password change based only on a log line. |
| `service_failed`, `cleanup_unconfirmed` | Keep the original error separate from the socket cleanup result. Verify socket ownership before recovery. |
| `stopped`, `exited` | Distinguish a normal stop from a returned error. A crash, forced kill or log write failure may leave no final record. |

## Diagnosing a folder that fails to load

On the same host, match the UTC time in `serve.log` with the operation in
`mailbox-helper.log`. A web `message_list_failed` or HTTP 503 can result from
a rejected field even with a running helper. Check the helper backend and
reason before attributing the failure to authentication. Time alone cannot
distinguish concurrent requests. Keep raw lines private.

For a folder listing, the helper omits an overlong optional To preview after
validating the complete value against the full header bound and control rules.
The Sent view already displays “Recipient unavailable” for an absent preview.
The message and its stored headers remain unchanged. A
`message_list_preview_omitted` warning carries `reason_code=to_preview_too_long`,
`limit_bytes`, `omitted_count` and `row_count`. It describes the parsed list,
not delivery to the browser. The helper still rejects malformed rows, invalid
message identities and values above the full header bound. Search and mutation
verification retain their separate strict parsing.

## Current Categories

The early logger currently distinguishes:

- `bootstrap`
- `config`
- `state`
- `http`
- `auth`
- `session`
- `mailbox`
- `submission`

This now covers the runtime foundation plus real browser, auth, session,
mailbox, and outbound-submission behavior.

## Sensitive Field Handling

Audit logs must support incident review without becoming a secondary secret
store.

Runtime audit events must not contain:

- browser session cookies
- raw session tokens
- raw persisted session lookup identifiers
- CSRF tokens
- passwords
- TOTP codes or TOTP secret material
- authorization headers
- message bodies
- attachment bodies

Session correlation uses `session_ref`, not `session_id`. `session_ref` is an
audit-only, domain-separated, truncated SHA-256 reference derived from the
internal persisted session identifier. It is deterministic enough to correlate
events for one session, but it must not be accepted as a browser cookie, session
filename, revocation target, or session lookup key.

`LogEvent::with_field()` defensively converts any attempted `session_id` audit
field into `session_ref`. Runtime call sites should still use `session_ref`
explicitly so code review does not depend only on the central safety net.
The text renderer escapes control characters and caps each displayed value at
1024 characters so untrusted values cannot forge a second log line or create
unbounded records. This protects record shape; callers must still keep secrets
out of events.

## Error-Handling Posture

The current bootstrap error model is intentionally handwritten and small.

It currently distinguishes:

- invalid configuration
- unsupported configuration values
- invalid state path boundaries

The purpose is to fail clearly and early when runtime assumptions are unsafe or
ambiguous.

## Non-Leaky Operator Errors

The current startup path follows these rules:

- operator-facing failures identify the configuration field that failed
- errors describe the violated rule
- errors do not print secret values because no secret-bearing settings are part
  of this slice
- startup exits cleanly on invalid bootstrap state rather than attempting hidden
  fallback behavior

Later runtime slices follow the same spirit:

- browser-visible failures use small stable messages
- audit events carry context without mirroring secrets or message bodies
- backend execution failures are translated into bounded user-facing outcomes

## Logging Level Model

The current runtime supports:

- `debug`
- `info`
- `warn`
- `error`

The logger applies simple minimum-level filtering so the event model remains
predictable before later subsystems start producing higher-volume output.

## Why No Logging Framework Yet

WP2 deliberately avoids adding a full logging stack at this stage because the
project still needs to prove:

- what the runtime actually does
- what events really matter
- which dependencies are justified

The early structured logger is enough to define the event shape without letting
tooling complexity outrun the implementation.

## Next Expansion Points

This model should evolve later to include:

- richer request-to-action correlation across mailbox and submission operations
- audit-log persistence and retention policy integration
- log rotation and retention policy for `/var/log/osmap`

Those should be added when real behavior exists, not preemptively.

## V6 Release Evidence

`V6_OBSERVABILITY_EVIDENCE_MODEL.md` defines the release-facing event and
redaction requirements. The V6 validator consumes the existing structured text
logs and records only status, path, ownership, mode, and evidence-source
metadata. It never archives raw application logs as a V6 closeout artifact.
