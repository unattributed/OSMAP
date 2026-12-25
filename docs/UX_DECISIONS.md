2026-11-06 — Trash uses normal Restore/Delete/Empty trash controls. Empty trash reviews the full saved folder independently of filters/pagination, confirms an exact snapshot and reuses bounded identity/retention checks; no wildcard expunge, new service, Documents feature or owner-mail QA deletion. Selected-action limit stays ten; incomplete inventories refuse.

# UX engineering decisions

2026-11-10 — Owner review removes the horizontal Workspace shortcuts bar from
the Mailboxes welcome page because its destinations are already in the left
navigation. Preserve the shared left menu and every dashboard panel, including
Quick Actions. This supersedes only that strip in the S08-06 visual reference;
the owner will review the corrected installed page before acceptance.

2026-11-10 — S08-06 adds Appearance → Presentation style, with Icons and Text
labels saved in the existing account Appearance record. Text labels is the
default. Compact actions and sidebar require fine, hover-capable input and no
coarse pointer; touch-capable and unknown-input devices retain visible labels.
Source-owned templates and fixed local widget mappings preserve accessible names
and existing operations. Forms, security facts, content and confirmation wording
remain readable. The cookie has no style authority. Records read versions 1–3
and write version 3; executable rollback retains current preference bytes and
requires compatible code for further Appearance editing. Approved mockups are
design evidence; installed qualification and product acceptance remain separate.
See [S08-06](UX_SLICE_S08_06.md).

Original decisions: 2026-09-29. Source: S00 intake against
`2a6993fe7df42a57f0cbb5fe3e33e331b400fef9`. Revision 1 is preserved in signed
history. The following original decisions implement the
operator's explicit autonomous engineering mandate recorded in the ledger.
They are delegated engineering decisions, not evidence of independent human
usability review, real-user recovery identity proof, or production acceptance.

## Revision-2 precedence — 2026-09-30 UTC

The operator's final-approved image correction and `UX_PLAN_AMENDMENT_R2.md`
supersede incompatible older visual/functional choices below. In particular:

- D01's narrow desktop rail is replaced by the approved labelled sidebar;
  settings has section search. Required Show/Hide, clipboard, auto-save and
  desktop notification controls remain open until a bounded first-party
  interaction work order and its CSP/isolation tests are recorded. Existing
  no-script behaviour does not qualify those controls as complete.
- D05 navigation places Security within Settings. All 27 approved pages and
  their controls are tracked, including independent Settings sections and
  cross-category search. Old finite menus do not erase new pictured controls.
- D05 Documents must consume authoritative mailbox/storage quota. The old
  100 MiB cap is an additional upper bound, not an independent account allowance.
  Quota authority and concurrent mail/document accounting must be qualified.
- D05 folder operations add protected subfolder lifecycle and hierarchy.
  Permanent deletion remains separate, confirmed and retention-policy-bound;
  unavailable policy never permits implicit expunge. Existing reversible Bin
  behaviour is retained and is not proof of permanent-delete capability.
- Compose initial defaults are Unsigned, Not encrypted, Encrypt-to-self Off;
  mandatory policy still blocks incompatible send. Example enabled settings
  are not default policy. Recipient availability is separate; green/orange
  preflight follows the exact bundle requirements.
- Login and TOTP retain the current implementation; no new auth mockup.

The original records below remain historical decision evidence. The amendment
controls where they differ; security and resource bounds continue to apply.

## D01 — Native HTML interactions and explicit navigation

Decision: retain server-rendered HTML, native forms/details, local inline SVG,
CSS and the current CSP. Do not add scripts or a frontend dependency. Message
selection, filter/sort and mutations navigate to a full response with stable
mailbox/query/sort/selected-message context. Browser Back restores a prior URL;
all authorization is rechecked on each request. State in a URL is a bounded
request, never authority. Folder/account changes clear incompatible selection.

This resolves the reference's contradictory pane-only/no-reload and no-script
requirements by choosing the latter and retaining equivalent workflow context.
The explicit engineering mandate delegates this interaction amendment. The
accepted deviation is full navigation, not omission of selection preservation.
Fingerprint copying uses selectable full text with an accessible label; no
false clipboard-success action. Native details disclosures provide bounded
menus and rail expansion. Compose formatting uses explicit server form actions
and preview under D05, without claiming caret-aware WYSIWYG behavior.

Appearance: system is the default. An authenticated account's saved preference
is authoritative when signing in and when opening/updating appearance settings.
A host-only, non-secret preference cookie can carry the active browser choice
across navigation, errors, redirects and logout; it never grants authority or
alters protected rendering. A later account login replaces it with that
account's own saved choice. Missing/invalid/duplicate cookie values select
system. HTTP parsing errors that occur before a request exists use system CSS.
Authenticated preference writes require session, CSRF and same-origin checks.
Keep appearance state separate from security preferences so old binaries can
roll back without rejecting a new key in their settings record. An isolated
atomic sidecar under the existing settings directory is the preferred migration.

Tests: account A/B login precedence, missing/malformed cookie, navigation and
reload, logout, all HTML/error routes, light/dark/system, forced colours,
keyboard, no script or external resources, no changes to rendering preference.

## D02 — Host-side isolated cryptography and bounded transient plaintext

Decision: extend V12 through a separately versioned runtime helper contract.
Preserve the historical scaffold and its refusal of cryptographic operations.
Browser handlers never run gpg, choose arbitrary helper paths or read a key
home. The trusted helper maps an authenticated, grant-bound canonical account
to operator-owned configuration and exact full fingerprints. Caller-supplied
account strings or key IDs alone do not authorize operations.

Data path: bounded fetched ciphertext/signed bytes -> authenticated helper
request -> per-account GPGME worker -> bounded result metadata plus transient
content -> existing MIME parser and renderer -> authenticated no-store HTML or
forced download. No decrypted body is written to state, drafts, logs, evidence,
temporary files or caches. Source viewing defaults to original ciphertext for
encrypted mail; decrypted source is not exposed by an ambiguous View Source
label. Replies/forwards require explicit authoring consent before quoting
decrypted text into a persisted draft; never auto-persist decrypted content.

The actual label is "Decrypted on mail host". The reference's device/browser-
only statement is not compatible with V12 and is superseded for this engineering
track. OSMAP makes no zero-access or zero-knowledge claim. The authenticated
browser necessarily receives displayed plaintext over TLS. Process memory,
browser memory, kernel buffers and privileged-host access cannot be promised
erased. Disable core dumps for workers, verify native confinement and encrypted
swap posture before enabling production decryption, and document residuals.

Bounds: 16 MiB crypto input and 16 MiB output, 64 KiB metadata, at most 50
explicit recipients, one operation/account and two global concurrent workers,
10-second worker deadline and fail-fast admission. Account identifiers are
canonical and bounded; unknown/duplicate JSON fields, unexpected status or
oversized output fail closed. Partial results never become usable plaintext.
Pipe/descriptor transport has explicit lengths; neither commands nor paths
are protocol fields. Separate process groups allow timeout cancellation and
reaping of descendants; no automatic retry after uncertain submission.

GPGME runs OpenPGP operations in offline mode with automatic key retrieval
disabled and no browser-triggered Pinentry. The library's documented offline
mode disables Dirmngr network use for OpenPGP with supported GnuPG versions.
See [GPGME offline mode](https://www.gnupg.org/documentation/manuals/gpgme/Offline-Mode.html)
and [Pinentry modes](https://www.gnupg.org/documentation/manuals/gpgme/Pinentry-Mode.html).
OS restrictions are additional controls, not a substitute for library settings.

## D03 — Explicit key custody, policy and interoperability profile

Decision: private keys are provisioned and unlocked by an operator outside the
web process. No private-key upload/export, passphrase form, callback or browser
key generation. Each account has a separate restricted key home and binding
record; helper workers cannot access another account's key home. The Shopkeeper
key and its agent are never mail keys. Tests generate disposable keys in an
owner-only scratch directory and retain only public fingerprints/statuses.

Mailbox agent unlock is an operator action with maximum 300-second cache for
the initial profile. A request uses error-on-Pinentry and reports locked-key
state without prompting or retrying. Production key backup is operator-owned,
encrypted and outside OSMAP state; loss of a private key cannot be repaired by
password/contact recovery. Rotation explicitly rebinds a new fingerprint;
old decryption keys may be retained only as separately authorized decrypt-only
bindings. Revocation disables signing/encryption immediately, invalidates any
cached capability and blocks delayed sends until policy is resolved. No
automatic fallback to an old key or cleartext.

Public-key UI accepts at most 1 MiB per import, 32 primary keys/account,
8 subkeys/key, 200 recipient bindings/account and one exact primary fingerprint
per recipient purpose. Reject secret-key material, ambiguous imports, expired,
revoked, unsupported or non-capable keys for the requested operation. Import
does not establish trust. A full fingerprint must be explicitly confirmed with
fresh password/TOTP step-up before a binding or required-send policy changes.
Capability reports crypto availability, account binding and user trust separately.

Initial qualified profile: RFC 3156 PGP/MIME multipart/signed detached
signatures and multipart/encrypted, ASCII-armoured outbound OpenPGP. Preserve
the exact signed MIME entity and canonical CRLF boundary rules. Restrict
generation initially to RSA keys of at least 3072 bits, SHA-256/SHA-512
signatures and AES-256 integrity-protected encryption supported by the installed
engine. Missing integrity protection, weak hashes, unsupported algorithms,
multiple/ambiguous signatures or unsupported packet versions fail closed;
no custom cryptographic primitives. SHA-1 fingerprint identifiers for legacy
v4 keys do not authorize SHA-1 message signatures. Full v6/RFC 9580 support
requires separate interoperability results before being claimed.

References: [RFC 3156](https://www.rfc-editor.org/rfc/rfc3156.html) defines
PGP/MIME and canonical signed entities; [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580.html)
is the current OpenPGP specification. The initial deliberately bounded engine
profile is not universal support for every format in those specifications.
Independently inspect emitted MIME and verify/decrypt with disposable receiver
key homes; where possible use a second mail implementation. Record an engine-
only interoperability limit if an independent implementation is unavailable.

Qualification must demonstrate positive and wrong-account/key, revoked/expired,
locked-agent, tamper, malformed, timeout, cancelled and crash cases on native
OpenBSD. Installed libraries and compilation alone do not enable capability.
Rollback disables the runtime feature, restores the prior binary/configuration
and leaves private key stores preserved; it never substitutes a different key.

### D03 interoperability extension — 2026-10-01

The operator selected an existing v4 Ed25519/CV25519 counterpart and explicitly
delegated engineering decisions for completing that round trip. Support these
exact existing curves through GPGME/GnuPG in addition to RSA at least 3072 bits;
the initial RSA key-generation default stays unchanged. Preserve strong hashes,
AES-256 integrity protection, full fingerprint/account/recipient bindings,
offline operation and error-on-Pinentry. Qualify both profiles with actual
disposable native operations and negative tests before enabling runtime crypto.
This does not claim full v6 support or change private-key custody. The execution
and test result are recorded in the ledger; the decision is also indexed in
`DECISION_LOG.md`.

## D04 — Authoritative identity changes and governed recovery

Decision: Dovecot remains authentication authority and its configured SQL account
backend remains the password authority. Read-only obsd1 inspection confirmed
a SQL passdb and running mysqld; no connection credentials were exported. OSMAP state is not a parallel password
database. Introduce an independently confined, typed account helper only when
the exact host backend adapter and rollback have been qualified. The web
process receives no database credentials, arbitrary SQL, doas capability or
general administrative command channel. Until then UI status is unknown or
unavailable and mutation routes refuse safely; this is incomplete capability,
not a passed identity slice.

Password change is own-account only, authenticated with current password and
fresh TOTP, same-origin, CSRF-bound and serialized. Step-up is action-bound,
single use, expires after 300 seconds and cannot change target account. Rate
limit to five failures/account and ten/source in 15 minutes with a 15-minute
cooldown. New password policy: 15–128 Unicode characters, at most 512 UTF-8
bytes, no controls, no silent truncation or mandatory composition rules; reject
unchanged input. Accept pasted passphrases. The helper uses the authoritative
backend's supported salted hash and conditional update, never an OSMAP custom
hash. Passwords exist only in bounded request/helper memory, never arguments,
logs, persisted drafts or evidence.

Successful change requires backend verification, an authoritative changed-at
timestamp, revocation of browser sessions including current, and the exact
mail-stack session containment/revocation required by the qualified adapter.
Concurrent login must check the same account epoch/lock. If the password update
has happened but revocation is incomplete, contain the account and report
manual reconciliation; do not restore the previous password or announce full
success. Existing SMTP/IMAP connections may outlive credential changes: never
claim they were revoked without tested host-specific evidence.

Recovery contacts: one verified address and one pending replacement/account;
syntax does not prove control. Add/change/remove requires the same step-up.
Verification uses 256-bit random single-use tokens, stores only a domain-
separated SHA-256 digest, expires after 30 minutes and allows five attempts.
Resend delay is 60 seconds, maximum three/hour and ten/day/account. A replacement
does not remove the old verified contact until proof succeeds. Notify the old
contact of a successful replacement/removal, without disclosing mail contents
or credentials. Pending state expires after 24 hours. No account enumeration
through anonymous routes or tokens in logs/Referer/third-party requests.

Recovery contact possession never resets TOTP or substitutes for independent
identity verification. The recovery coordinator records requested -> identity
reviewed -> contained -> sessions revoked -> factor replacement -> reconciled
states. Existing operator tools retain their independent human-approval and
private-terminal requirements. An agent cannot attest a real person's identity,
sign recovery approval on its own authority or claim production recovery from
synthetic custody. Interrupted mutation stays contained and requires explicit
reconciliation. Production contact messages and real-user recovery remain off
until separately authorized human-backed qualification. Controlled local sink
tests can qualify code without contacting real recipients.

## D05 — Finite actions, private stores and concrete budgets

Decision: implement only the following pictured ancillary functions. Every
store is canonical-account scoped, owner-only, bounded and versioned. Mutations
require session/CSRF/same-origin and serialized revision checks; opaque IDs do
not confer ownership. Names are display metadata, never filesystem paths.

| Area | Exact behavior | Limits and failure policy |
| --- | --- | --- |
| Navigation/menu | Compose, Inbox, Sent, Drafts, available Archive/Trash, Documents, Security, Settings, Sessions, Sign out; expand/collapse through native disclosure | No arbitrary command entry. Missing folder/capability yields explicit unavailable state, not a broken success link |
| Reader more | Reply, Reply all, Forward, Move, Archive, Move to Trash, Restore from Trash, mark read/unread, star/unstar, View Source, labels, snooze | Single messages or at most 50 selected UIDs. No permanent delete or implicit expunge; report partial success precisely |
| Contacts | Explicit account-private address selection for compose; user-entered display name and address | At most 200 entries, 100-byte display name and existing address parser bounds; no automatic harvesting from mail or trust inference |
| Labels | Create/rename/delete label, attach/detach to current or selected messages | 32 labels/account, 32 Unicode characters/128 bytes each, 8 labels/message; folder + UIDVALIDITY + UID identity; reconcile move results rather than attach to a reused UID |
| Documents | Private upload/list/forced-download/move to bin/restore/delete after explicit confirmation | 100 documents, 10 MiB/file, 100 MiB/account including bin; opaque storage IDs, 200-byte names; no inline preview. Bin retained 30 days then eligible for bounded cleanup |
| Notifications | Account event inbox and read state for actual password/contact/key/session/policy/job events | 200 events or 90 days, whichever is smaller; no message bodies, fake scores or automatic external notices |
| Drafts/uploads | Save, resume, save-and-close, minimize to saved draft, CSS expand, confirm discard; stale revision refused | 50 drafts/account, 30-day expiry, 50 MiB/account; existing stricter per-request/per-file limits remain in force; temporary uploads expire after one hour |
| Formatting | Explicit server actions for bold, italic, underline, numbered/bullet lists, links, emoji and local image attachment; preview | Constrained source notation with visible syntax and deterministic sanitized HTML + plain alternative. No scripts, arbitrary HTML/CSS, remote-image fetch or caret-aware WYSIWYG promise |
| Image action | Select/upload a local image as an attachment; constrained embedded CID output only after delivery/rendering tests prove parity | PNG/JPEG/GIF by content signature, 5 MiB cap within attachment quota; never fetch a URL or imply image malware safety |
| Send menu | Send now, pre-send check, schedule; crypto choices capability/policy-bound | Canonical or operator-allowed From identities only; ordinary To/Cc/Bcc and existing recipient caps. Bcc absent from visible headers and Sent metadata according to explicit policy |
| Scheduled send | Save bounded send job, inspect/cancel/edit pending job, dispatch once at/after explicit UTC instant | 20 jobs/account, at most 30 days ahead, 50 MiB/account, one worker/account and two total. Show exact UTC plus browser-independent account timezone text; reject ambiguous local/DST input rather than guess |
| Snooze | Account-private hide-until marker, restore to original visible context at expiry | 100 markers/account, at most 30 days, never deletes/moves mail secretly; stale UID is removed as a marker, never retargeted |

Formatting actions preserve existing form fields and explicitly append or wrap
user-selected source text through a server form; preview shows the exact
sanitized outgoing alternative. They are real operations, not decorative
toolbar buttons. Unicode emoji can also be entered normally. A missing feature
stays listed as incomplete in acceptance coverage.

Send/Sent policy: deduplicate recipient envelope addresses while preserving
To/Cc display intent; exclude the current sender from Reply All. Bind In-Reply-
To/References to validated original headers; never accept injected new headers.
Store the final emitted message in Sent. Encrypted Sent storage uses the same
ciphertext with encrypt-to-self when selected/required; no plaintext duplicate.
Bcc envelope copies do not reveal Bcc addresses in headers. Hidden-recipient
key IDs and per-recipient envelope requirements must be tested before claiming
Bcc privacy for encrypted messages; otherwise protected Bcc send refuses.

Scheduled jobs preserve the explicit authoring intent and serialized revision.
At dispatch revalidate account, sender, recipients, key bindings, expiry,
revocation and required policy. If a required private key is locked, mark
blocked and notify in-app; never send cleartext. Persist transitions before
submission. A crash/timeout after submission begins produces an unknown state
requiring read-only reconciliation, never automatic resubmission. Pending jobs
can be cancelled; submitted/unknown jobs cannot be portrayed as cancelled.
Forward wall-clock jumps dispatch a job at most once; backward jumps never
resubmit. Retain completed/failed metadata for 30 days, without plaintext body.

## D06 — Exact development and host authority

The operator grants full engineering authority on parrot-2TB and
obsd1.blackbagsecurity.com in this task's work window, with check-in at
2026-10-01 00:00 America/Toronto (04:00 UTC). Use this for local source changes,
test-only tooling, isolated native builds, synthetic fixtures and reversible
OSMAP changes needed for qualification. Preserve unrelated host services and
worktrees. No Vultr action is included. GitHub publication is distinct from
local signed deliveries; no remote push has been performed.

Read-only preflight on 2026-09-29 confirmed strict known-host SSH to
192.168.1.44 as foo, exact hostname, OpenBSD 7.9, clean `~/OSMAP` at
`2a6993fe7df42a57f0cbb5fe3e33e331b400fef9`, Rust 1.94.1, GPGME 2.0.1p0,
GnuPG 2.5.18 and nginx 1.30.4. Both `osmap_serve` and
`osmap_mailbox_helper` were running. This observation is not qualification of
future changes and does not establish any real-account recovery fact.

Native source transfer uses a signed reviewed source snapshot in a task-specific
work directory before any installation; no blind reset of `~/OSMAP`. Synthetic
accounts use `.test` identities or a separately frozen reserved validation
account in the exact live work order. Deliveries go to a local sink; external
mail is excluded. No existing personal password, factor or private mailbox key
is replaced. Recovery approvals retain their human requirements.

Before deployment record old/new source and binary digests, native gates,
service configuration, state schema and reversible backup. Rehearse restore.
Install only the narrowly required OSMAP binary/helper/configuration; health,
Host rejection, loopback binding and representative synthetic workflows must
pass. Roll back on service failure, new boundary regression or unreconciled
state migration. Never use an assumed Roundcube fallback. Preserve failing
evidence, reconcile changes once, restore temporary accounts/secrets/jobs and
confirm health. Keep obsd1 evidence explicitly separate from Vultr production.

## Threat and migration map

October 1 public-inventory checkpoint: the separately versioned protocol carries
only authenticated canonical-account requests and bounded public metadata.
It does not invoke the historical V12 crypto scaffold or enable mail cryptography.
The V12 HTTP source checks retain their prohibition on crypto/runtime helper
references, with exact reviewed presentation-literal/symbol exceptions shared
by `maint/security/openpgp_http_boundary.py`. Its negative controls reject old
helper invocation, inventory runtime/process access, unreviewed files and nested
file-name substitutions. Synthetic parser access is limited to its test fixture.
Command construction stays in `src/auth.rs`; process tests use a Rust child
fixture without shell execution. Native production activation remains disabled.


| Threat / authority | Required control and negative evidence |
| --- | --- |
| Unauthenticated/cross-account caller | Existing canonical session and grant boundary on every route/helper; wrong-account IDs denied before body/key access |
| Hostile mail or key metadata | Escape template data; sanitizer/MIME bounds apply again after decryption; status is typed metadata, never trusted HTML |
| Forged browser state | Same-origin/Host/CSRF checks; stale revision and tampered UID/fingerprint refused; theme cookie has no security effect |
| Compromised web worker | No database credential, private key home, passphrase or arbitrary helper command; bounded grants and worker isolation |
| Resource exhaustion | Enforced request/record/aggregate quotas, deadlines and concurrency limits; oversized input rejected before expensive work |
| Interrupted privileged mutation | Write-ahead intent and explicit unknown/contained state; no automatic password/factor/send retry |
| Old binary/state rollback | Additive versioned sidecars; bounded parse, unknown schema refusal, migration backup and tested old-version behavior |
| Concurrent updates | Account-store locks, revision preconditions and atomic rename; no lost unrelated settings or silently overwritten draft |
| Retained sensitive data | No credential/key/body capture; private scratch cleaned within its own scope; public evidence only statuses, hashes and synthetic visuals |

New state stores require versioned schemas, unknown-field refusal where
authority is involved, strict record/byte limits and owner-only atomic writes.
No existing record is silently rewritten merely by reading it. Destructive
migration requires an individually tested restore path. D01 appearance uses a
separate sidecar; later modules must explicitly record their migration before
runtime wiring. A discovered incompatibility remains open in the ledger.

## S00-02 current D01–D03 reconciliation — 2026-10-03

This append assesses source `66117e7e7aa299f27cd5d8760ea709290a1a597d` against the existing accepted R2 plan and
recorded direct engineering authority. It distinguishes original declarations,
subsequent bounded implementation and unresolved qualification. It neither
reopens already delegated decisions for repetitive approval nor accepts the
user's failed mail journeys. Later implementation must correct gaps in their
owning slices while preserving current security boundaries.

### D01 — bounded Compose enhancement; native server workflows remain

The original no-script declaration is historical, rather than an accurate
statement about every current response. The later ledger work orders **S03-01C
local composer controls** and **S03-02 / PAGE15 automatic draft saving** record
the operator-authorized Compose-only extension. The latter explicitly supersedes
the earlier local-only/no-network Compose allowance for bounded same-origin draft
saving; it does not permit external requests or scripts on Reader/authentication
pages.

`src/http/compose_enhancement.rs` includes one fixed repository script, admits its
exact SHA-256 in `script-src`, uses `connect-src 'self'` and denies event-attribute
scripts with `script-src-attr 'none'`. No message content is interpolated into
script bytes. `src/http/compose_local.js` submits only finite draft fields to
`/drafts/autosave` and reads `/drafts/autosave/config` with same-origin credentials,
redirect refusal and no-store semantics. Automatic saving is opt-in, defaults
Off, and uses only the configured 30/60/120-second interval while the page is
visible; pending files/source attachments require manual saving. Saves have one
in-flight operation and a 15-second client abort; uncertain results pause rather
than retry. Confirmed
responses update verified draft identity/revision and browser history. Client
abort is not proof that a backend write did not occur.

Native Save, formatting/preflight and explicit stale-key review remain separate
server actions. Existing fallback/CSP tests and bounded browser evidence are
reused for their recorded scope, not rerun merely to reconcile these decisions.
This does not establish every required clipboard, Show/Hide, notification,
no-reload pane or keyboard interaction. Unmapped or unexercised controls remain
open in their owning slices. Preserve Login/TOTP and the approved design; no
framework dependency or broader CSP exception is authorised by this append.

### D02 — distinguish crypto execution, authoritative mailbox and browser

The current integration separates three trust/data paths: the development web
and configured crypto execution are on **obsd1.blackbagsecurity.com**; mailbox/auth
operations and authoritative Sent use **mail.blackbagsecurity.com** through the
existing authenticated relay; the browser receives rendered plaintext over TLS.
Outbound transport remains the separate obsd1 sendmail/relay path. These are
source/retained-configuration findings, not a new inspection of host state or a
claim that transport delivered a message.

`src/http_gateway_protected.rs::render_protected_snapshot` assembles an owned
stored source and calls the authenticated crypto processor. `src/protected_message.rs`
reparses resulting MIME and uses the existing validated-session renderer; it
clears plaintext compose quoting so this reader cannot automatically feed decrypted
content into an autosaved draft. Original encrypted source remains distinct.
`maint/openpgp-runtime/crypto.c` sets offline/local-key operation, denies automatic
retrieval/import and uses error-on-Pinentry. The web process is not a private-key
or passphrase interface.

Source bounds remain 16 MiB content, 64 KiB metadata and 50 explicit recipients, with
length-delimited authenticated frames, a 10-second deadline and bounded admission
(one operation per account, two global workers). Source resource/confinement
controls and prior native results retain their assessed scope. Compilation,
source checks or this append do not establish current encrypted swap, complete
memory erasure or fresh native qualification.

The current reader text **Decrypted on mail host** does not identify a hostname.
In this topology it must not be interpreted as browser-only execution or proof
that the authoritative storage host performed decryption. Accurate execution-
location presentation and author-consented protected reply/forward remain
explicit review items for their owning S06/S07 workflows. No zero-access,
zero-knowledge or universal plaintext-erasure claim is supported.

### D03 — public browser operations and private custody are different

Browser management imports public certificates and changes explicit account/
recipient bindings and policy through typed, account-isolated, revision-checked
operations with fresh password/TOTP step-up. Import alone establishes no trust.
There is no web secret-key import/export, passphrase entry or private-key
creation interface. Private custody, provisioning, encrypted backup and private
unlock remain operator operations outside the web process; Shopkeeper signing
and its workstation agent are separate from mailbox keys and the host agent.

`maint/openpgp-runtime/deployment_unlock.py` records a 300-second isolated host
cache and uses the operator's real terminal/Pinentry. `crypto.c` requires agent
access for Sign/Decrypt, while Encrypt/Verify use public material without private
unlock. A Locked result can also reflect failed confinement/socket admission,
not merely cache expiry. Public-only encryption and fully permitted ordinary
sending must not be assigned an unnecessary private unlock prerequisite. Current
required policies still refuse incompatible requests without downgrade.

The operator's later terminal output reports revision5, signing/decryption warmup,
helper restart, sign/verify, tamper refusal, self-encrypt/decrypt and selected
Proton public encryption PASS with no binding write and no external delivery.
Its timestamp was not supplied: it proves that checkpoint, not present cache
availability or a successful browser Send. Earlier locked and all-Send failures
remain open; no unknown refusal is attributed universally to cache expiry.

The existing interoperability extension authorises the bounded v4 profile:
RSA at least 3072 bits and exact Ed25519/CV25519 material; SHA-256/SHA-512 signatures;
AES-256 with the worker's accepted integrity-protection status; detached signed
and encrypted PGP/MIME with exact canonical bytes. Current 40-hex fingerprint
checks and v4 signature checks do not establish general v6/RFC 9580 support.
Unsupported/ambiguous capable subkeys, weak algorithms and failed integrity are
refused. Existing disposable native operations qualify only their recorded
profiles and conditions. Independent Proton receipt/signature, readable encrypted
Sent, protected return, and human fresh-auth key lifecycle remain unaccepted.
Backup/rotation/revocation and missing/locked/tampered/timeout/crash handling must
be checked through their existing owning cases; a custody declaration is not
execution evidence.

### Advancement and remaining scope

S00-02 completion requires this reconciliation, exact source/authority/evidence
references and independent outcome review, not another live mail or crypto probe. Required repository delivery hooks remain
authoritative.
Carry unresolved controls/runtime limits into the existing ledger and owning
slices. S00-03 next reconciles D04–D06 against actual implementation and standing
authority. Preserve the ordered epic, existing code and valid earlier evidence;
known ordinary and protected Send failures cannot be erased by this append.

## S00-03 D04–D06 reconciliation — 2026-10-03

Append-ready technical-writer draft, prepared read-only from source
`66117e7e7aa299f27cd5d8760ea709290a1a597d` and the current standing user direction.
Root integrates this only after the predecessor delivery. This draft neither
modifies the accepted plan nor accepts S00-03 or any application journey.
Retain the original dated D04–D06 records above; the following distinguishes
their intended rules, current source capabilities and unresolved qualification.

### D04: authoritative account changes remain distinct from presentation

Dovecot and the authoritative mail-account backend remain the authentication
and password authorities. OSMAP presentation preferences do not grant another
From identity or become a parallel password database. The older September 29
obsd1 SQL/mysqld observation is historical; it does not establish the current
Toronto backend's exact password-write adapter, account epoch, changed-at
source or session-containment capability.

Current source facts:

- `src/settings_identity_ui.rs:41–48` and
  `src/http/routes_identity_preferences.rs::handle_identity_preferences_update`
  provide display-name/Reply-to preferences for the canonical account. The
  email field is read-only; additional sender identities are unavailable.
  `src/identity_preferences.rs:1–10,26–63` supplies bounded presentation data,
  not account/password administration.
- `src/http_gateway_auth.rs:6–35` builds Dovecot authentication and the separate
  file-backed TOTP verifier. `maint/mail-backend/relay.py::ssh_argv` supplies the
  bounded development transport for the auth/mailbox purposes. Successful
  authentication through that transport does not supply a password mutation
  capability.
- `src/settings_security_ui.rs:40–55` still renders disabled password/TOTP
  management and unavailable recovery-contact status/management. The current
  dispatcher has no password-change or recovery-contact browser mutation route.
  These are missing required capabilities, not passed identity/recovery slices.
- `docs/TOTP_OPERATOR_RECOVERY_SOP.md:3–24,28–48` describes separate interim
  operator-assisted factor recovery and a fixed-account controlled rehearsal.
  It does not authenticate a real claimant, provide a browser recovery workflow,
  recover mail identities or allow an agent to attest someone's identity.

The original D04 own-account step-up, bounded password handling, authoritative
conditional write/verification, changed-at result and session impact remain the
design requirements for their assigned slices. Contact verification must prove
control before replacement; it must not bypass MFA or independent recovery
identity proof. The exact current backend writer/epoch/containment integration,
password and contact workflows, interrupted-result reconciliation and real-user
recovery evidence remain **open**. Do not treat a saved display name, valid
session or synthetic recovery rehearsal as their acceptance.

### D05: finite ancillary functions, quotas and migration remain bounded

Preserve the original finite action inventory and stricter existing limits.
Revision 2 supersedes incompatible presentation choices and requires Documents
to consume authoritative mailbox/storage quota; the historical 100 MiB document
cap is an additional ceiling, not an independent storage entitlement. No new
general command, arbitrary administrative API or unbounded groupware is implied.

| Area | Current inspected source | Existing semantics and remaining gap |
| --- | --- | --- |
| Contacts | `src/contacts.rs:1–27`, `src/http/routes_contacts.rs` | Explicit private contacts, 200 entries and 100-byte display names; no harvesting or OpenPGP trust inference. Account-private address selection is separate from recovery-contact proof. Current functional/UAT acceptance is not inferred here. |
| Labels | `src/labels.rs:14–19,211–212,239–275`, `src/http/routes_labels.rs` | 32 labels/account, 8/message, bounded revision-checked private records and source-defined current message identity handling. The 8 MiB record bound explicitly is not mailbox/storage quota. Correct move/stale-identity outcomes need their focused evidence. |
| Snooze | `src/snooze.rs:15–17`, `src/http/routes_snooze.rs` | 100 markers and 30-day maximum; a private visibility marker rather than silent mail movement/deletion. Expiry, missing identities and current browser outcomes retain their own tests/UAT. |
| Notifications | `src/notifications.rs:11–26`, `src/http/routes_notifications.rs` | Source supports 200 events/90 days and only SessionIssued/SessionRevoked kinds. The broader approved password/contact/key/policy/job/delivery event scope is incomplete; no invented score, fake event or implicit desktop permission. |
| Drafts and intent | `src/draft.rs:32–37`, `src/send_journal.rs:378–388` | Existing 50 drafts, 30-day age and 50 MiB draft cap; versioned send-attempt state. Storage/result preservation is separate from current successful Send, authoritative Sent and recipient receipt. Unknown dispatch is not an automatic retry. |
| Folder lifecycle | `src/http/routes_folder_create.rs:40–90`, `src/settings_copies_ui.rs:114–116` | An authenticated/CSRF-bound creation route exists. Rename/move/delete remain unavailable; mailbox summaries and virtual size do not establish shared quota or disk consumption. Required protected-folder, non-empty disposition and lifecycle outcomes remain assigned acceptance work. |
| Documents/storage | `src/http_ui.rs:278–279`, `src/settings_copies_ui.rs:115`, `src/welcome_ui.rs:147` | Documents navigation and usage/quota remain unavailable; no Documents dispatch/store was established in S00-01. Authoritative concurrent mail/document quota accounting, bin/retention and upload/download lifecycle remain missing/open. |
| Scheduling/permanent deletion | `src/http_ui.rs:2114`, `src/http/archive_ui.rs::page` | Schedule and permanent deletion are disabled; archive dates and retention management are unavailable. No scheduler/retention backend is established by these controls. Reversible Bin/restore must not be relabelled permanent delete. |

The original resource budgets and their revised shared-quota constraint remain
requirements, not measured current runtime guarantees. In particular document,
scheduled-storage and global quota concurrency cannot be demonstrated by local
record caps. A missing quota or retention authority must not permit implicit
expunge or provide a false “space available” result.

Reuse the source's private-record machinery rather than introducing another
store framework: `src/private_account_file.rs:1–4,49–78` provides namespaced
account records and a held file lock; callers own bounded versioned schemas.
Contacts/labels/notifications retain revision checks. Composition preferences
already have source-defined legacy v1/v2 reading and v3 serialization
(`src/composition_preferences.rs:83–131`). This is source capability, not proof
of every rollback or live migration. Each future state change must record its
own existing schema, compatibility/unknown-version behaviour and restore path
in the current work order, without destructive rewriting on read.

Controlled `.test` fixture identities and isolated local sink namespaces remain
the default for bounded engineering tests. Their coverage must be labelled
synthetic and cleaned by the assigned owner. Duncan's authoritative account and
the selected Proton recipient are the agreed real UAT scope; do not replace
their passwords, factors, private keys or saved policy to make fixtures pass.
Synthetic or reserved-account recovery does not become real-user proof.

### D06: current standing scope supersedes the expired window

The user's renewed full engineering authority and explicit epic resumption
supersede the September 29 record's October 1 check-in window. Current AGENTS.md
and the user's October 1 instruction also supersede the old “no remote push”
restriction: completed contextual Shopkeeper-signed commits are verified and
promptly synchronized to the current GitHub UX branch. Source synchronization
is separate from deployment, functional qualification and human acceptance.
No additional routine approval checkpoint or parallel status board is added.

The development frontend and native validation target remain
`obsd1.blackbagsecurity.com` at `192.168.1.44`. The authoritative account/mailbox
data are on `mail.blackbagsecurity.com`. This existing backend integration is
in scope; the historical blanket “no Vultr action” cannot be used to prohibit
the explicitly requested authoritative auth/mailbox connection. It does not
grant unrelated production administration or recovery identity attestations.

The exact paths are distinct:

- Authentication: Dovecot auth test uses the configured auth socket
  (`src/http_gateway_auth.rs:6–20`); the bounded relay has fixed auth/mailbox
  purposes, peer checks, static configured destination and SSH authority
  (`maint/mail-backend/relay.py:29–34,56–59,81–128`). Remote forced-connector
  authorization is a deployment prerequisite, not newly measured here.
- Mailbox reads and Sent append: helper/direct selection is configuration-bound
  (`src/http_mailbox_backends.rs::build_mailbox_list_backend` and
  `build_message_append_backend`, lines 203–218). The intended deployed helper
  route uses the authoritative mail backend. Current configured paths, grants,
  peer identity and data authority must be checked before live qualification.
- Submission: the runtime constructs the local sendmail service
  (`src/http_gateway_mail.rs:208–218`). Previous deployment evidence describes
  obsd1's existing SMTP/Brevo path; this draft does not inspect or certify its
  current configuration, accepted handoff or delivery.

Native source/binary identity, relevant gates, bounded installation and recovery
remain required within standing authority. Preserve unrelated state and retained
failures; use no assumed Roundcube fallback. A known failed required journey
reopens readiness. Keep exact build/configuration/account evidence with its
actual scope instead of carrying September 29 host observations forward.

The operator controls the next actual external Send. Do not submit a parallel
agent message or run an obsolete probe. An ambiguous submission is reconciled
read-only before retry; preparation, transport acceptance, authoritative Sent,
provider receipt/decryption/signature and human acceptance remain separate.
All reported Send failures remain unresolved by this draft. Current policy,
private-agent availability, backend identity and destination outcomes are not
live-verified here; no keys/policy/service changes or email operations occurred.

### 2026-10-06 — bounded active-peer admission and diagnostic precision

Admit only the reviewed five active Search/Move/Flag peer paths over signed
93016e6. Preserve grants, request/response limits and postwrite uncertainty;
no policy expansion or unused-route work. Match native and installed source
before claiming delivery. Preserve S07's seven native source tests separately
from operator acceptance.

A retained qualifier failure must identify a closed stage and first failed
predicate on its initial result, without exporting private values. Apply this
small rule to existing qualifiers rather than adding a diagnostic framework.
A current operation baseline cannot retroactively clear an older failure.
Continue independent UX/backend work while SDK module preparation proceeds;
never broaden a quota build into whole-server bootstrap or activate a limit
that would block the operator's over-limit existing mailbox.

### 2026-10-15 — preserve ambiguous installed folder outcome and repair work

The installed Bin request timed out at its unchanged client read limit despite
a later server-generated303 and exact current Renamed witness/Binned receipt.
Preserve the original failure, original request and durable journal. Reconcile
current identity/content read-only; never repeat Append/Bin or clear the marker.
A separately admitted remaining Restore/Delete continuation may use the proven
current result without fabricating an earlier observed reply. Remove only
redundant APPLY preparation while retaining engine fresh authority, capacity,
CSRF and original budgets. Do not infer the entire latency cause from source.
After new web admission, keep matching new pair images and completion state;
stop admission on activation failure rather than downgrade stateful readers.
Continue real non-leaf and label-filter implementation; no leaf-only waiver or
human UAT before matching installed functional QA and independent audit PASS.

## 2026-11-03 — S07 signed-send public certificate and private unlock boundary

Owner sign-only to an unregistered recipient requires no recipient key or encryption policy. The sender private key must still be usable by the mail-host agent. Current observed agent configuration has300-second default/maximum cache; no proof of cache expiry at the failed request is available. Preserve the native private-key/passphrase boundary; do not weaken key protection or collect passphrases in webmail.

Include the own account-bound public certificate automatically inside signed MIME using existing authenticated public-admin RPC, account lock, exact primary fingerprint and public-keybox revision. Native export is public mode0, read-only and agent-independent. Refuse export mismatch/unavailability before dispatch; retain the authored request/draft and existing Sent/replay behavior. Encryption-only/ordinary mail does not export a certificate. No new dependency, service, cryptography or persistent certificate cache.

Release/WSTG impact: authenticated read-operation correlation, cross-account export refusal, revision races, public-only bounds, no downgrade/dispatch on failed export or Locked signer, signed attachment integrity, encrypted source and exact Sent/replay require matching focused Rust/native evidence. Broader Daybreak Blue code review and OWASP WSTG remain pending production-release gates; unit or fixture success is not owner UAT acceptance.

## 2026-11-03 — Owner-selected eight-hour UAT unlock and final-user boundary

Owner explicitly selects eight hours after native unlock for obsd1 development. The fixed Duncan operator utility uses28800seconds for both GnuPG cache limits, preserves native Pinentry/keyfile protection and forbids external cache. It takes effect on next successful native warm; installation does not warm a key or restart the agent. Rust native verification checks actual spawned agent flags and recovered signature, with no eight-hour wait or Python functional test actor.

Recommended final-user journey remains a separate unimplemented boundary: authenticated user composes/selects Sign/Send; a cold key requests one in-app Unlock signing action, then the same message can be sent and own public certificate is attached automatically. Ordinary users should need no SSH, service restarts or manual key-to-address association. Rust should own authenticated session/account authorization and the bounded unlock/lock lifecycle while existing isolated GnuPG/GPGME performs cryptography. Browser-based server custody introduces a new transient secret-handling path and must be explicitly engineered/tested; it is not delivered by extending the native cache or porting only the operator launcher.

## 2026-11-03 — Personal private keys distinct from contacts; browser provisioning authorised

The operator explicitly requests own private-key upload and its optional passphrase in Settings/keys, and clarifies that a user's personal key is different from contacts' public keys. This supersedes the earlier operator-only D03 provisioning/unlock restriction for this bounded implementation; historical decisions and frozen plan bytes remain preserved.

Reuse the existing isolated crypto service for personal import/unlock/lock. The public-admin service remains public-only. First implementation admits the matching private key for the currently mapped account primary/signer/decrypt pins, with the full configured fingerprint visible before upload. It does not implement arbitrary key rotation or overwrite already installed private material. Current private keys remain in place and use Unlock. No private-key export is added.

Private-key upload requires real fresh primary/TOTP verification and the current guarded session, account epoch, CSRF and binding revision. Unlock/Lock use the current authenticated session and CSRF, with the separate key passphrase when needed. Private-operation permissions are account/session/epoch-bound, expire within the session and the selected eight-hour cap, and cannot be inferred from a warm shared agent. Ordinary signing/decryption on opted-in mappings refuses missing permission; public encryption/verification and contacts remain independent.

An isolated fresh-agent proof must reject an incorrect passphrase even when the live agent cache is warm. Only after candidate proof may the helper publish absent private material without replacing existing files, or warm/start the exact mapped account agent. No OSMAP or public mail-service restart is part of normal user unlocking. Preserve passphrase protection for protected input; label unprotected input truthfully under helper-only private-file custody. The passphrase itself is transient input and is not saved alongside the key, in drafts, logs, argv, environment or browser preferences. Best-effort buffer clearing does not claim complete erasure of allocator copies or swap. Server key custody remains explicit.

The personal lifecycle and composed HTTP/native qualification subsequently passed, followed by the source-bound obsd1 Web/crypto installation and Status-only readback under the actual Web principal. Duncan's existing protected key and other account state were preserved. This establishes agent-owned installed readiness within the mapped-key scope; actual owner unlock/signing and T09 acceptance remain separate and pending.

## 2026-11-04 — Opt-in remembered-browser personal-key access

The owner authorizes remembering personal-key access across fresh authenticated
sign-ins on a personal browser. Every sign-in still uses email, password and
TOTP. The checkbox is unchecked by default; ordinary Sign out removes remembered
permission. Public/contact keys and the accepted S07 mail workflows are unchanged.

A proven unlock establishes one fixed 28,800-second deadline. Remember/Resume,
status and private operations cannot extend it; each derived session grant is
also capped by that session's expiry. Web/helper RAM retain token hashes only;
the host-only Secure/HttpOnly/SameSite=Strict cookie contains a random revocable
credential, never the passphrase. Existing native GPG memory caching remains a
separate prerequisite. No persistent passphrase store or new cryptography.

Restoration follows successful ordinary MFA admission and new-session validation,
with helper account/epoch/private-revision/deadline checks. Natural auth expiry
can be followed by fresh MFA and restoration within the original deadline.
Logout also removes the capability when the auth session is absent/expired;
ambiguous cookies refuse restoration but all valid presented capabilities can
be revoked. Explicit session-management revocation conservatively locks personal
key access account-wide. Account Lock/new proven unlock revoke earlier leases.
A key-service restart loses helper grants; Web restart loses remembered
restoration records, although an already-valid session grant may remain usable
until its existing deadline. Server-side key custody is unchanged.

Helper revocation failure removes Web restoration authority and browser cookies,
but reports cleanup unconfirmed rather than claiming all earlier helper grants
are gone. The current auth session is signed out independently; the owner can
reconcile through account Lock. Longer/multi-day persistence, automatic sign-in,
shared-computer opt-in and production-release assurance are outside this change.

Remembered access additionally requires an authoritative account credential epoch.
Legacy session-only accounts without that epoch may still unlock within a session,
but cannot establish or resume cross-session remembered permission. This prevents
legacy credential changes from carrying an old remembered lease into a new login.


2026-11-04 owner acceptance: the optional remembered-browser personal-key
workflow is UAT PASS, accepted and approved. Its original eight-hour deadline
stays fixed, normal email/password/TOTP admission remains required, and ordinary
Sign out clears remembered permission. This closes the follow-up within S07;
longer persistence and broader release assurance are separate decisions.

## 2026-11-05 — Owner scope correction and bulk notification dismissal

The owner states Documents was removed from the project and was not approved. Stop Documents development and its UAT invitation; preserve earlier execution/evidence without treating it as authority to continue or silently reverse the mailbox/quota cutover. The current task is only **Delete all notifications** beside **Mark all as read**. Reuse NotificationStore locking/CAS and the existing dismissal set in one atomic publication. Include hidden optional notices, retain source facts for bounded replay suppression, preserve separate audit records, and allow newly recorded events to appear. No new storage service, dependency or Python tooling.


## 2026-11-05 — Schedule in the saved account timezone

The owner requires scheduled-send entry in the timezone configured in OSMAP. Reuse the saved fixed UTC offset and strict existing civil-date parser; show the local time first, with UTC secondary, and persist the same absolute UTC instant. A canonical offset carried by a form must match the current authenticated account preference. Missing, tampered or changed context refuses before mutation instead of guessing. Existing jobs are not reinterpreted. This uses existing fixed-offset preferences; named-zone daylight-saving automation is separate scope.

A confirmed journal transfer to scheduling projects the retired source draft as a read-only Scheduled copy linked to its job, without asserting that the job remains pending. Reserved or uncertain transfers remain Paused. Cancellation never rearms the consumed source draft. Existing immutable capture, duplicate-send, owner, CSRF and final-send policy controls remain in force.


## 2026-11-06 — Make Drafts and Bin actions usable in the ordinary flow

Repeated UAT showed that a hidden per-row delete action did not repair disabled
scheduled-copy selection. Reuse the existing authenticated, revision-bound bulk
discard review and confirmation for confirmed copies. Keep captured messages
read-only and expose their existing scheduled-message link directly. Preserve
uncertain-state refusal and captured jobs/consumed intents. Move the existing
single Bin action form above rows and enlarge selection targets; actual mouse
and keyboard checks qualify usability separately from retention/native deletion.
Use isolated fixtures in the existing Rust browser test, no new Python tooling.

## 2026-11-06 — Retire scheduled sources without rearming delivery

After durable capture and confirmed journal transfer, remove only the exact source revision. Legacy confirmed Scheduled copies may be explicitly discarded while keeping the captured job/payload and consumed intent. They stay noneditable: editing captured content belongs to Scheduled messages, and cancellation never rearms the source. Uncertain attempts remain protected.

Reuse fixed-offset Schedule conversion for Snooze, with current owned-offset binding and independent cancellation. Normalize timezone-less native dates at the producer with TZ=UTC, then apply the account display offset once. Install only the existing helper retention input for Duncan Trash on obsd1; retain native policy/revision/identity/CSRF/review/confirmation checks. No owner data deletion, public mail configuration change or new Python tooling. The final S08 inspection excludes Documents and preserves accepted folder, notification and scoped scheduled-delivery evidence.

## S08-05 logo continuity — 2026-11-10

The owner narrows S08-05 to the existing login logo across all branded pages.
Reuse that exact trusted SVG in the shared header and preserve current copy,
links and behaviour. Original S08 acceptance remains closed; icon display mode
and Junk are separate extensions. No new UI module or backend work.

## S08-05 owner acceptance — 2026-11-10

The owner states: “I have reviewed all OSMAP pages and APPROVE PASS this slice as complete”. Record S08-05 PASS / ACCEPTED / CLOSED. Reuse matching engineering and independent-review evidence; no further logo UAT or runtime action. Original S08 remains accepted, S08-06/07 remain queued, and unrelated parent/V14/release obligations retain their existing status.

## S05-02 optional expected fingerprint — 2026-11-11

The owner directs that the expected full primary fingerprint be optional for
public ASC import. OSMAP reads the internal identifier from the file when blank;
a provided expected value still requires an exact native match. This removes a
manual knowledge prerequisite without granting identity trust, approving a key
binding or enabling encryption. Existing native public-only inspection, exact
keybox delta/CAS, in-use restrictions, session and fresh-factor checks remain.
The follow-up uses the existing S05 specification/work order and disposable
native Runtime path. No owner credential/key operation is performed by agents.

The correction is installed on obsd1 from signed source4a6eae5. Actual omitted
multipart import and explicit native mismatch refusal pass; authoritative
inventory, binding restrictions, fresh verification, trust/private preservation
and unchanged mail availability remain. Owner performs any real import with
their own authentication. Engineering delivery and owner acceptance stay separate.

## Responsive controls and autosave refusal handling — 2026-11-11

The owner authorizes the reviewed page fixes with S05's smallest-correction
method. Shared CSS adapts to viewport/input capabilities; preserve readable
text, natural vertical scrolling, user zoom, touch labels and account appearance.
Requested descriptive destinations and scoped setting saves remain text in Icons.
No browser fingerprinting, new runtime dependency or automatic zoom is added.

Autosave first/repeat persistence works through the real Runtime/private store
and the browser timer. Bounded live log metadata shows one earlier409 followed
by successful200 responses; the historical409's precise reason is UNKNOWN.
Only finite, exact, same-origin prewrite refusal receipts may stop automatic
saving while preserving edits and allowing explicit manual correction. Unknown,
stale, missing/foreign-draft or uncertain replies keep the existing lock and
no-retry rule. Server authority, CAS and send intent checks remain unchanged.

The native200percent/large-font check exposed header overflow. Actual geometry
identified the nonwrapping account/status group; the small-width header now
wraps without shrinking fonts. Earlier mobile-height, fixture-availability,
Firefox-startup and zoom failures remain retained with matching corrections.
The preexisting aggregate V14 reader trust-strip wording refusal is preserved;
affected later UI/CSP/accessibility gates pass. No full release claim follows.

The reviewed correction is installed from signed source1b451971: normal hooks
2,363PASS/0FAIL/91ignored and fresh source/origin parity pass. Matching native
Runtime/store and form checks pass; all598 compiler inputs match. Webde20c844
loaded with five protected-state pairs unchanged, nine roles healthy and explicit
obsd1 HTTPS200. Prior d39a executable and hashed read-back evidence are retained.
No owner account operation or public-mail restart/configuration change occurred.
Source/native/installer and final installed/docs independent review are GO;
normal signed record preservation accompanies delivery. Owner review remains
pending, separate from engineering readiness and full release qualification.

## Owner panel controls — 2026-11-11

Use explicit text exceptions on selected-folder and General/Reading settings
actions; use contextual icons consistently in Security Controls under Icons
mode, preserving Text labels and touch fallback. Dashboard descriptive links
share alignment, typography and trailing arrows. No Inbox/autosave/backend
behaviour change follows from the supplied contextual screenshots.

Scoped panel correction delivered from signed source549078a5,
normal hooks and fresh source/origin parity PASS. Matching native General/Reading
forms, installed executable446b0928, protected-state comparisons and
explicit obsd1 HTTPS200 pass. Preserve the two push failures and earlier
source/touch/pin diagnostics. Owner review is pending; native form/anonymous
readiness evidence does not claim live owner-account or full release acceptance.

2026-11-11 — The owner states “UAT PASS” and “UAT approves”. The installed
panel-control correction is ACCEPTED/CLOSED; its pending owner review is
superseded by this explicit approval. Existing source/native/installed/review
evidence is reused. This is documentation-only closeout, with no new product
change, deployment or acceptance of a separate remaining slice.
## S08-07 Junk third view — 2026-11-11

The owner requests Junk on the existing Archive / Bin page. Use the existing
account-owned literal Junk mailbox as a third tab, with truthful Received
dates and existing search, reader and identity-bound Move controls. The left
navigation names all three views. A missing/unavailable Junk folder stays
unavailable; no folder is created or guessed. Saved Bin alone retains Restore,
Empty trash and permanent deletion. This extension adds no spam classification,
training, delivery rule, retention or mail-service configuration. Use the S05
failure-analysis and smallest-correction method; source, installed and owner
acceptance remain separate. See [S08-07](UX_SLICE_S08_07.md).

## Inbox selected-message actions and explicit spam feedback — 2026-11-22

The owner's authenticated Inbox observation supersedes the discoverability and
training exclusions that left required actions unusable. Keep the existing
identity-bound Move/Bin implementation, but surface it in a visible selected-
message action bar instead of an icon-only disclosure. Label the reversible Bin
action **Delete Selected** and state that it is not permanent erasure. Add a
bounded exact-identity Read/Unread action using the existing flag backend.

**Mark as Junk** is not an alias for Move. For each selected message OSMAP first
retrieves the current identity-bound stored source, submits only that bounded
message to Rspamd's privileged `/learnspam` endpoint through a fixed root helper,
requires positive confirmation, and then invokes the ordinary exact-identity
move to the account-owned literal Junk folder. The helper has no caller-selected
controller command, path or header, and reaches a dedicated mode-restricted Unix
controller socket without carrying a controller password through OSMAP. If
learning is unknown, no move or automatic retry follows. If learning succeeds
but the move is refused or unknown, report the partial outcome and direct the
owner to the ordinary Move control rather than repeating training.

The selection limit remains ten. No wildcard operation, implicit expunge,
automatic training from the contents of Junk, lowering of Bayes thresholds,
new folder creation, or use of owner mail as a qualification fixture follows.

## OSMAP service availability correction — 2026-12-02

The observable outcome is that one transient parent-witness deadline does
not permanently take down the native account-password service, and concurrent
starts of the OpenPGP inventory or public-admin helper cannot remove a live
listener. A real custody identity change must still stop the service with a
bounded, source-owned diagnostic. The browser launcher must record an
unsolicited signal exit as a failure. Public mail configuration and services,
account data, credentials and factors are outside this correction.

The source baseline is `5ea7e06` on `origin/main`. `/root` owns source
integration, Git and host actions; an independent reviewer checks the changed
custody and service-launch paths. The installed prerequisites are the actual
OpenBSD `rc.subr`, protected account runtime directories, helper process/socket
identities and the two hosts' current service configuration. Their observed
versions are evidence, not admission predicates. Earlier operation duration
and cost were not measured and remain UNKNOWN.

The smallest source checks are the custody failure-class regression, a forced
two-start OpenPGP listener race, the browser-launcher exit discriminator and
the normal developer gate. Expected results are one complete parent-witness
retry only after a deadline, a separate bounded protected-file check, refusal
on identity or descriptor change, preservation of the winning listener, and
accurate exit classification. Native OpenBSD
and installed functional checks remain separate and NOT RUN for this candidate.
Two failures at one functional boundary stop further retries for combined
reassessment; uncertain resources stay under existing exact-owned recovery.
Source checks do not establish product or host qualification.

### Native OpenBSD test stop and reassessment — 2026-12-02

The signed source candidate is `509eb7ae` (draft PR #114). Its normal
`make security-check`, pre-commit and pre-push gates passed. The obsd1
OpenBSD Python socket-recovery, forced listener-race and browser-launcher
checks passed; the same focused checks passed on Toronto. No installed
service artifact changed.

Two obsd1 attempts to compile the narrow Rust custody test failed in `rustc`
with allocation errors before the test could run. The second used one job,
disabled incremental compilation and debug data. Both failures are at the
same native lib-test compile boundary; further compile retries are stopped.
The shell's soft data limit was 1,572,864 KiB, with a 134,217,728 KiB hard
limit; physical memory was 16,450,846,720 bytes. Independent reassessment
identified the inherited per-process data limit as the strongest supported
cause, without claiming the unobserved peak allocation or an inadequate
host-memory floor. The first two runs' exact elapsed time and cumulative cost
were not retained and remain UNKNOWN.

The next proposed action is one non-root obsd1 test in a fresh shell with only
its soft data limit raised to 4,194,304 KiB, read back before dispatch. Use
one Cargo job, no incremental build or debug data, a ten-minute outer timeout,
bounded compiler diagnostics, and OSMAP service checks before and after. The
operator authorized exactly this one additional test after the two-failure
stop and independent reassessment; the original work order lacked a finite
native-build allowance, and the two failed attempts remain counted. Failure
stops further retries. Installation and functional acceptance remain NOT RUN.

The authorized third attempt passed on obsd1 at source `509eb7ae`: one native
custody test ran and passed with the 4,194,304 KiB shell-local soft data limit,
one Cargo job, incremental compilation and debug data disabled. Actual elapsed
time was 126 seconds; the compiler/test process exited zero and all six checked
OSMAP services passed post-test rcctl checks. The private log was copied to the
owner-only sprint evidence root and read back at SHA-256
`1c7f87fa655b51aea450d09b05878fcaf4fa79e2e5e7f2022077d56d3eb912a8`;
its receipt read back at SHA-256
`2520f9cb8b80619ba7b128f6167bfade4a5846e9676d24bc163216b60923bcb1`.
This checks the native custody regression but does not qualify the installed
sealed service, a password-change journey, or Toronto binary deployment.

### Staged service rollout work order — 2026-12-02

The operator authorized a staged obsd1-first, Toronto-second rollout. The
observable outcome is that the reviewed account-password, browser launcher,
OpenPGP listener wrappers, socket recovery helper, and Toronto Admin rc entries
are installed from one pinned signed source and the affected OSMAP services
start, stay available through bounded checks, and preserve public mail service
operation. No mail configuration, account data or factor changes are in scope.
Source publication and a native unit test alone do not satisfy this outcome.

Before installation, pin current installed hashes, owners and modes; build the
OpenBSD account-password executable once from the exact source; check the
generated wrapper through the actual recovery consumer on OpenBSD; and test
the existing installer's admission and rollback path against each target's
actual custody. The installer previously admitted only Toronto; this work
order adds exact obsd1 hostname admission with a real staged-artifact success
and rollback regression. Verify that change on the installed target before
any password binary replacement. Use exact-owned backups and readback hashes,
then stop/start only the affected OSMAP services in dependency order. Minimum
post-install checks are rcctl process and socket state, fixed diagnostics,
browser login-page HTTPS, Admin loopback availability on Toronto, the
read-only installed account-epoch readiness check, and an operator-controlled
password-plus-TOTP login before functional acceptance. Password change and
other account mutations remain outside this rollout and unqualified by it.

`/root` owns the single host/Git queue; an independent reviewer checks source
and installer changes. The finite allowance is one bounded candidate build on
obsd1 and one controlled installation/rollback attempt per host, with a stop
on any unknown artifact, refused prerequisite, failed service health or first
functional failure. The two prior native compile failures and one passing
revised test remain counted as separate evidence; their earlier elapsed cost
is UNKNOWN. No automatic retry or expansion to public mail services follows.

The one obsd1 release build from source `509eb7ae` passed in 292 seconds.
The resulting OpenBSD binary SHA-256 is
`72c14c63a549374b22993e4b119f1f1601cb2a65c10b978aa7661b12477486f1`;
its private build receipt read back at SHA-256
`68c421ab56167524e42725e2693b02c47840661996d93a1ba20b02d62d9c8527`.
The copied single-link candidate and receipt hashes match on obsd1 and
Toronto. This is source/build evidence only; no installed artifact or service
has been changed by this step. The exact stage dispatcher must pass
`--check-only` on each host before creating the root-owned installer stage.

## OpenBSD regression corrections after the Sent merge, 2026-12-25 UTC

The operator requested a separate reviewed correction and a complete passing
Rust run before the application rollout. The delivery lead owns the isolated
build, test and host queue. Independent review covers the diff and rollback.
The first broad native run used a temporary directory inheriting wheel. Using
a private directory owned by the test UID and effective GID resolved 18
failures. Twelve tests still failed and two aborted in isolation. The operator
authorized a new correction after independent reassessment. Earlier costs
remain unknown. Bound this work to two attempts per changed boundary before
reassessment, a single production activation and restoration on check failure.

* The local controller test reached setsockopt after pledge narrowed the
  helper to stdio. Configure both timeouts on the connected descriptor before
  sealing. Keep all controller I/O after the seal and grant only the socket
  in the feedback rule. Exercise real pledge and a locked, socket-only view
  in a disposable client. The test parent owns the fake listener and cleanup.
* Explicitly close the peer before releasing the terminal writer. Retain a
  datagram endpoint while checking that the refused descriptor sent no bytes.
  Neither test relies on platform-specific half-close or last-close behaviour.
* Remove returns from finally blocks in two synthetic Python workers. Python
  3.14 warnings on stderr broke their bounded JSON receipt contract. Retain
  the size check, strict parsing and independent file witness.

For native Rust tests use a short private TMPDIR. On OpenBSD run
`export TMPDIR=$(mktemp -d /tmp/om.XXXXXXXX)` and
`chgrp "$(id -gn)" "$TMPDIR"` before `cargo test --locked --offline`.
Verify the directory and a newly created file have the intended group.
No root execution or changes to the system temporary directory are needed.

Release and WSTG scope covers least privilege, bounded controller I/O,
no-write refusal and lost-receipt behaviour with synthetic inputs. No live
training, credential-backed WSTG, password changes or full release assurance
is implied. Backend host integration belongs in openbsd-self-hosting. Require
clean workstation and native default Rust suites on the merged revision
before sending the shared web and mailbox executable. Check both processes,
the helper socket and HTTPS, then verify a real Sent listing separately.
