# D5h1 - disposable serialized admission lab

This is the first bounded slice of D5h, after the accepted D5g model. It
composes the accepted D5a, D5d, D5e, D5f and current-sample subset of D5g
in one disposable synthetic fixture. D5b remains part of D5d's existing
reducer and finalization contract; no new finalization path is introduced.
It is not a service, production authorization, deployment, provider,
real clock, external continuity/fencing proof or authenticated closure.

## Scope and trust boundary

The fixture supervisor alone owns the independent stable nominations,
current snapshot, historical actors, raw D5d store and SQLite connection
lifecycle. Python object mutation, arbitrary code inside that trusted
process, replacement of imported modules and real guest access are out
of scope. The one in-process lock is not a lease, cross-process fence or
external serialization mechanism. The unchanged D5d store provides actual
SQLite BEGIN IMMEDIATE, replay, compare-and-set and commit/rollback.
Independent authenticated negative admission and independent outer disposal
must remain available outside this adapter. A denial is not a failure latch
and is not evidence that an effect or resource is absent.

The fixture starts from an already admitted, bound synthetic run. D5d
seeding in tests is not new authentication for ADMIT, CONSUME, BIND,
allocation/release intent or other operations. Those paths, cleanup,
incidents, successful closure, finalization and external effect execution
remain outside this adapter. Only ADVANCE and LATCH are admitted, and the
unchanged D5d reducer still decides their actual eligibility. No new effect
intent is created. A D5d receipt is a synthetic journal position, not a
permission to act or evidence of external execution.

## Independent nominations

Current contains the D5g Scope, clock sequence and interval, registry
revision/digest and registry, D5d Witness and (for ADVANCE only) a D5e
ApprovalContext. The scope binds authority/store ID, epoch, run, grant,
D5a envelope hash, current journal head, clock epoch and original time
window. The fixture separately pins HistoricalActors, expected D5a
fields and exact envelope bytes. The current source registry is independently
nominated, never constructed from a submitted observation. Historical
approval actors and key hashes are independent nominations, not recovered
from an untrusted source record. D5d also compares stored actor identities
and envelope bytes under its current witness. The caller must not supply a
D5d Evidence object, arbitrary facts, verifier-result boolean or transaction
callback to this adapter.

The harness is responsible for current authority, actual time freshness,
key enrollment, revocation history, source epoch/ownership and independent
witness acquisition. Local monotonic comparisons do not authenticate those
facts, prevent a trusted harness from falsely nominating a new registry,
or prove rollback protection across supervisor replacement. Revocation is
checked against the nominated current keys; real irrevocable revocation
history and enrollment/rotation policy are not implemented. Current time
uses uint32 synthetic ticks, not system-clock units. Current uncertainty,
registry digest/shape, source role ordering, distinct registry identities,
sample order and registry age use the exact D5g helper predicates. They
are private implementation helpers of the pinned accepted module, not a
new generic API. No D5g closure cut or SOURCE_CLOSED fact is fabricated.

## Transaction and refresh

1. The supervisor acquires one nonblocking lock, shared by publish and
   admit. Busy requests are rejected and must be independently retried or
   reconciled; there is no waiting queue or auto retry.
2. Match current nomination against the supervisor's pinned witness and
   head. Verify the D5a envelope and D5g current sample/registry. Verify
   the exact D5f request, observation, record, independent event nomination
   and source signature using the existing fixed local verifier. Match
   authority, historical actors/key hashes, and selected registry role,
   actor, source ID, epoch, key digest, validity and revocation. D5f limits
   remain in force. No submitted facts are trusted as a ledger assertion.
3. For ADVANCE, require current run/head and unexpired original time
   window, observation at or after not_before and not after current.lower,
   and current.upper minus observed tick at most four. Four is a synthetic
   policy choice, not a production time bound. Verify both D5e signatures
   with the independent current context, matching scope, original interval,
   historical actors/key digests and context.now == current.upper. Derive
   only CURRENT_AUTHORITY, ELIGIBLE and the exact D5f facts for that edge.
   For LATCH, derive only CURRENT_AUTHORITY and the exact negative reason.
   The original positive approvals and original expiry are not inspected
   on LATCH. Selected safety-source eligibility, registry/current sample
   and observation order still apply. Stale CANCELLED may refer to a known
   historical head; D5d validates the historical digest, source progression,
   bound instance and actual current phase. Other stale requests are denied.
4. Re-read the complete D5d snapshot with the independent current witness;
   match the exact current run/head and historical actors. Reject an already
   committed request ID as a new admission. D5d retains its separate raw
   historical receipt behavior. No historical receipt is treated as new work.
5. Set the supervisor blocked flag. Call actual LabStore.apply with the
   derived Evidence and exact witness. In the fixed before_commit fixture
   hook (after replay, guard checks and uncommitted journal/projection writes),
   verify the same stable current snapshot again and run the actual D5a,
   D5e/D5f and D5g current predicates again as applicable. Compare the
   derived evidence and exact receipt identity, run version and store
   revision increments. The fixed hook starts WAIT_BEFORE; exactly one
   successful before_commit moves it to WAIT_AFTER with the checked receipt.
   Exactly one after_commit_before_ack with that same receipt object moves
   it to ACKNOWLEDGED. Each invocation first invalidates the transition;
   failed validation, duplicate, reordered, unknown or mismatched hooks
   cannot later yield success, even if a hook exception is swallowed by a
   fault-injection wrapper. The returned receipt must be the same checked
   nonhistorical receipt and the hook must be ACKNOWLEDGED. Missing either
   notification cannot produce a returned admission receipt. This is a
   bounded interface contract with the fixed accepted store, not evidence
   of spontaneous notification faults in normal D5d or real crash durability.
   The lock prevents a competing publish/admit on this supervisor during
   the transaction. This is serialized revalidation of stable nominations,
   not a fresh external time sample at commit or proof that real time did
   not advance during cryptographic verification. SQLite independently
   rejects conflicting writers or obsolete witnesses.
6. On success update the pinned witness/head and unblock. Before another
   admission the harness must publish a fresh matching nomination. Publish
   keeps immutable scope/time-window fields, checks exact pinned position,
   conservative interval order and registry revision/digest consistency.
   The prior registry sample sequence/tick cannot regress, and equal sample
   sequence requires the same tick. The supervisor retains the accepted
   anchor intervals in the immutable clock epoch across publications and
   committed head changes. Against every retained anchor, an earlier
   registry sample must be at/before its lower tick, an equal sequence must
   match its lower tick, and a later sample must be at/after its upper tick.
   Equal anchor sequences require identical intervals; later anchors may
   not overlap earlier ones. D5g still validates the new sample against the
   new anchor. Only intervals with sequence strictly below a successfully
   validated new sample are discarded: that sample has already satisfied
   their upper bounds and every future sample has no smaller sequence/tick.
   Equal-sequence intervals retain their upper bound for the next sample.
   Exact repeat publication never adds another interval. At most 64 retained
   intervals (a synthetic fixture choice, not a production retention policy)
   are allowed. A would-be overflow raises TIME_HISTORY_LIMIT rather than
   evicting any unreconciled interval. Once the nomination, immutable scope,
   exact witness/head and registry revision/digest checks have passed, any
   contradictory publication-order check raises TIME_ORDER; that or a
   history-limit denial leaves the last accepted snapshot/history intact
   and irreversibly blocks normal ADVANCE for this supervisor lifetime
   (TIME_RECONCILIATION_REQUIRED for an otherwise valid signed advance).
   Later consistent publication can refresh negative handling and safely
   prune history, but cannot clear the normal-block flag. LATCH still uses
   its existing independent selected-source, current-nomination and D5d
   admission checks without positive approval/expiry dependencies. This is
   a separate volatile flag from the ambiguous transaction block in step 7;
   neither is durable external reconciliation. Replacing the supervisor is
   not an authorized recovery protocol. Changed current head changes the
   scope and registry digest, requiring a new registry revision. This does
   not renew a grant.
7. On known predicate/store denial during apply, unblock only after a full
   successful readback under the original witness exactly matches the
   original committed snapshot. Otherwise, or on an unexpected exception,
   missing/mismatched commit receipt or ambiguous acknowledgment, remain
   blocked and require independent reconciliation. The adapter does not
   recover automatically, replay requests, or allow publish to clear the
   blocked flag. No claim is made about durable blocked-state persistence
   if the supervisor process is lost. No independent safety/cleanup path
   may rely on the adapter's blocked flag or availability.

## Evidence and review

The actual existing D5d journal persists synthetic Evidence, not the raw
D5e/D5f signed records, D5g current nomination, or key registry. Replaying
that journal is not a second cryptographic authentication and does not
reestablish trust. Durable authenticated provenance, external continuity,
clock/source ownership, serialized current-state acquisition, crash recovery
of the supervisor, operational signing/registry integration, independent
disposal and complete closure/finalization remain distinct follow-up work.
Do not infer production authority, actual closure, role separation or
provider/effect reconciliation from these tests.

Run the focused tests from the repository root with:

    python3 -B -m unittest discover -s tests -p test_security_cgroup_admission.py -v

Tests use disposable SQLite databases and five ephemeral OpenSSL-generated
Ed25519 keys, no committed keys, provider requests or external services.
The signature tests construct canonical records independently of the
verifier builders. The integration tests exercise all four ADVANCE edges,
actual signature verification before and within a transaction, invalid
bytes/signatures and correctly resigned wrong identities, time/registry
revision/revocation denial, stale cancellation and sticky failure,
source sequence and phase guards, unavailable witness, rollback after an
injected second-verification failure, competing supervisor calls during an
actual transaction, an independent writer before apply, real SQLite writer
contention and simulated lost acknowledgment after an actual commit. Added
regressions exercise all three multistep clock contradictions, repeated
lagging samples, exact endpoint controls, safe pruning/upper-bound retention,
head/registry changes, 64-interval capacity and no normal reopening after
conflict or overflow; actual LATCH after expiry still succeeds with unrelated
revoked keys and no approvals. Fixed-hook fault simulations forward actual
D5d callbacks, test duplicate/reordered/unknown precommit stages with full
rollback, and missing before/after/both, duplicate or wrong receipt after
commit, swallowed duplicate and mismatched returned receipt. Real commit
readbacks and blocked follow-up are distinguished from the simulated faults.
The separate raw D5d fixture safety path remains usable in the lost-ack test.
No claim of a real process crash, machine power loss, real external time,
actual cryptographic compromise, malicious same-process code or operational
disposal test. The complete independent exact-candidate review and all
existing branch, PR, protected merge and main CI gates remain mandatory.
