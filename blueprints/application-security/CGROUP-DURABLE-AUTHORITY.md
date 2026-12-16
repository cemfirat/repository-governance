# Durable authorization and evidence-state contract (9D5c)

**Status:** proposed design for independent exact-candidate review.
This refines the [D4 manager and lifecycle contract](CGROUP-MANAGER-LIFECYCLE.md)
including the accepted D5a envelope equality and D5b whole-transcript
predicates. The [D1-D3 identity boundary](CGROUP-IDENTITY-BOUNDARY.md)
and [application security standard](../../standards/application-security.md)
remain mandatory. Nothing here issues a grant, installs a database,
authorizes a VM, changes a process, releases a probe or activates a
scanner. No storage engine, provider, signing technology, identity
authority, numeric operational deadline or deployment is selected.

## 1. Authority and continuity

The external supervisor, outside the disposable guest, owns the single
authoritative run history, the allocation/disposal control plane and
the independent hard outer deadline. The manager owns only the fixed
in-guest lifecycle and independently acquired live evidence prescribed
by D4. Neither the guest nor its roles can write the authority store,
mint approvals, allocate a grant, advance a phase, choose an instance,
clear failure, declare disposal or extend a deadline. An authenticated
manager message still requires verification of its specific evidence;
a transport credential is not proof of the claim it carries.

Before admitting a run, independently authenticate the owner decision
and independent technical review, not merely two different reference
strings. Verify distinct responsible actors, permitted scope, exact
artifact/build/image/boot/installation identities, approved supervisor,
fixed lab operation, role reservations, cost/resource/network policy,
expiry and disposal obligations. Verify that the decisions actually
cover the identical immutable run envelope. Technical review alone
does not authorize spending or provisioning; CI success is neither
decision. The owner decision is bound to this one run and grant;
a reusable technical review may cover other separately authorized
runs only within its exact immutable accepted scope. No automatic
renewal or reissue. Revocation, expiry and changed policy block new
effects. The reviewed authority mechanism must enforce those facts;
the D5a synthetic reference grammar does not establish them.

The supervisor derives the D5a expected record from those independent
immutable decisions, never from a guest or submitted record. Compare
the exact version-1 canonical envelope using verify_envelope. Retain
the exact accepted bytes, content identity and references to authenticated
approval evidence; keep the two actor identities and their authorization
scope independently verifiable. D5a equality is necessary for that
synthetic representation, not an authentication, signing or provenance
scheme. The exact deployed acceptance profile and identity mechanisms
must later be selected and reviewed separately.

Persistence means acknowledged committed data survives the failure model
of a specified storage configuration. It is not protection against
deletion, administrator tampering, restored snapshots, split brain,
lost fencing, cloned stores or compromised keys. Operational authority
requires independent continuity of the authoritative store identity,
generation, ownership and monotonic committed position, outside its
rollback domain, plus authenticated writer identity and enforceable
fencing. A hash chain within a restored store, a local generation
counter, a backup timestamp or an empty database cannot establish
that continuity. Specify and prove the external continuity/fencing
mechanism before an operational deployment. Never initialize a
replacement store as if no grant had been consumed. If continuity
cannot be established, freeze authorization, allocation, release and
successful finalization, treat outstanding effects as uncertain, and
reconcile/dispose through the independent supervisor boundary.
Recovery requires explicitly reviewed authority, not a local reset.

## 2. Logical records and bounds

This is a logical schema, not DDL, a wire format or an exposed API.
All records are versioned, closed to unknown or missing fields and
strictly typed; required conditional members are present only in their
specified state. No arbitrary path, command, credential, guest-supplied
object locator, executable, free-form status or unbounded output is
interpreted as authority. An implementation must pin the precise
canonical representation and check lengths/types before decoding,
serialization or database access. Immutable content identity must be
computed over exact reviewed bytes, with a reviewed digest algorithm
and domain separation for different record kinds. A digest is not a
signature. All operational identifiers and evidence remain private.

| Logical record | Immutable or monotone content and ownership |
| --- | --- |
| Authority continuity | Store identity, independently established epoch/fencing generation and committed continuity reference; operational writer proof and external continuity source |
| Approval binding | Run/grant/review/owner-decision references; authenticated actor/decision identities and exact evidence digests; exact accepted envelope bytes/digest; immutable approved artifact/policy/role reservation bundle and deadline policy |
| Grant tombstone | Global grant key, sole run key, owner-decision key, approval binding identity and committed consumption receipt; never delete, reuse or transfer while any replay is possible |
| Run head | Immutable run/grant/approval/authority identity; version, last journal sequence and digest, D4 phase, cumulative allocation knowledge, optional single instance binding, sticky failure/cancel/expiry and release-disabled flags, effect status, final-result reference and incident/continuity state |
| Instance binding | Supervisor-nominated instance reference, independently acquired immutable provider/account/scope/resource identity and creation/boot evidence; exact D5a binding bytes/digest; never rebind to another instance |
| Journal event | Schema, run/grant/approval/envelope identity, applicable instance binding, event kind, source authority and authenticated evidence reference, source sequence/event identity, prior head version/digest, assigned journal sequence, bounded outcome/phase/observation fields and record digest |
| External effect | Run-bound single-use operation identity, exact fixed action and immutable policy identity, applicable independently owned resource identity, fencing generation, committed intent and observed result/uncertainty references; no executable command or guest target |
| Final result | Exact immutable terminal history version/digest, accepted evidence manifest and independent disposition/closure evidence, derived classification and commit identity; no caller-supplied PASS |
| Incident record | Separate append-only reference to the affected run/final record, authenticated contradiction/continuity/disposition fact, sticky invalidation and independently established resolution evidence; cannot rewrite execution history |

A run key is unique across the full authoritative continuity domain.
A grant key is globally unique across run keys in that domain, not
merely unique within a run. A single-run owner-decision key may bind
only its exact approved run/grant. The one accepted instance identity
is unique within the approved provider account/scope and resource
generation; provider identifier reuse must be disambiguated by an
independent immutable creation identity. A second instance, partial
additional resources or ambiguous create result are reconciliation
incidents, not an alternative binding. Operation identity is unique
within the run and operation slot; source-event identity is unique
within the authenticated source and its reviewed epoch, with a
run/instance-bound content digest. Use independent source progress
where required, not just a sequence invented by the guest.

For the next *synthetic local persistence lab only*, use these explicit
proposed ceilings: D5a version-1 32-lowercase-hex reference grammar and
64-lowercase-hex nonzero content fingerprints, 4096 bytes per envelope
or instance-binding record, 4096 bytes per other encoded record,
32 ordinary journal records per run plus 4 reserved failure/disposition
records, at most 9 projected D5b phase events, and 32-bit positive
sequence/version values with zero reserved for the initial head.
Use at most 2 run identities and 2 grant identities per disposable
fixture store; no general service or operational workload. These
are artificial lab limits, not production capacity or cryptographic
choices. Check the bound before copying/allocating records; reject
counter overflow, missing/extra/duplicate members, invalid types,
unsupported versions and unknown codes. A bounded evidence manifest
references privately controlled exact evidence; it does not embed
raw procfs output, secrets or arbitrary child content. The future
operational limit, reserved emergency capacity, retention and storage
failure policy must be justified and reviewed before use. Exhausted
capacity blocks progress and success; it must never block independent
outer disposal. If even reserved capacity is unavailable, the external
continuity/incident authority must quarantine and reconcile rather
than resume the experiment. No silent truncation, overwrite or recycling
of tombstones or failure records to make room.

## 3. Transaction and admission contract

A trusted supervisor-only writer performs a closed operation against
an independently expected run identity, grant identity, authority
epoch, current head version and previous journal digest. Validate
authentication, authority/continuity, schema, size, immutable bindings,
event source, operation slot, source sequence and expected phase,
trusted-time eligibility for normal execution and the evidence
required by that particular operation and outcome before admission.
Loss of success-only evidence or expiry does not prevent admitting
authenticated failure, cancellation, cleanup or incident facts.
Revalidate facts that can change at the serialized decision boundary;
stale validation results cannot be carried across that boundary.

Every admitted mutation is one atomic durable transaction: enforce
unique keys and immutable fields, compare-and-set the expected head
version and digest, append the exact next journal record(s), update
the derived head, and write the necessary unique tombstone/effect or
terminal result. The atomic write either commits all of these or none.
For an accepted operation the new version is exactly previous version
plus one; journal sequences are contiguous and assigned by the
authority (not a caller), with the number of appended entries reflected
in the head. For a first lab use one journal entry per accepted mutation;
a larger batch requires a separately reviewed atomic grammar. Initial
creation uses an absent-key precondition and a unique run key. No
read-modify-write with a separate unguarded write, last-writer-wins,
upsert that overwrites old authority, version wrap or generic
administrative update. Serialize conflicting decisions across all
affected unique keys, not only a single run row. Specify actual
isolation, locking/conditional write, durability and failure semantics
for the chosen engine before claiming it implements this contract.

Commit is the linearization point for a ledger mutation, not for an
external action. No allocation, role release or other work may be
triggered by a tentative transaction, uncommitted row, cache, event
notification or ordinary success response. The effect boundary in
section 4 is additionally required. A durable commit receipt identifies
the exact committed mutation; it is not a reusable bearer token.

| Closed operation | Preconditions | Atomically recorded consequence |
| --- | --- | --- |
| Admit PLAN | Unique run, verified immutable approval binding and continuity; no actual allocation | Initial run head and approval evidence; no grant consumption or execution permission |
| Consume | PLAN, allocation NONE, eligible distinct approvals, fresh policy/deadline and no failure; grant and one-run owner decision unspent globally | Unique immutable grant tombstone, consumption receipt, D4 PLAN to AUTHORIZED event and new head |
| Allocation intent | AUTHORIZED with committed consumption, no prior allocation intent, no failure, current authority/fence and deadline | Single fixed allocation operation intent; cumulative knowledge at least SUSPECTED, no claim of actual resource existence |
| Bind instance and boot | AUTHORIZED with committed consumption and allocation intent; authoritative exact create/instance/boot evidence, no conflict or latched failure, all D4 prerequisites | Single immutable instance binding and verified evidence, cumulative KNOWN; exclusively normal AUTHORIZED to BOOT_VERIFIED |
| Advance verified phase | Only the four NORMAL edges explicitly assigned in the exclusive transition partition below; exact bindings, independently obtained mandatory evidence and no latched failure | Next authoritative event and head, with evidence references; never a guest-defined state or a reserved edge |
| Release intent | PLACED, consumed grant, exact bound instance, fresh paired D1-D3 and placement/readiness evidence, no prior intent, no fail/cancel/expiry, valid fence/time | Unique single-use release intent; no phase advance or claim that worker has been released |
| Observe release | Independently observed exact effect of the committed release intent, stable gates and required ordering; no conflicting cancellation or uncertainty | Atomically record confirmed effect and exclusively normal PLACED to PROBE_RELEASED; an invalid, failed or uncertain observation must instead use Latch/transfer |
| Latch/transfer | Authenticated relevant failure/cancellation/expiry, uncertainty, missing evidence, continuity loss or supervisor takeover; never requires permission from a guest | Sticky failure and release-disabled state, cumulative allocation knowledge and only the assigned nonterminal failure edge or same-phase obligation below; no new execution |
| Cleanup/disposition | Owned resources only, independently verified cleanup/disposition evidence or explicit missing/uncertain evidence; only the assigned NORMAL cleanup edge if its prerequisites are met | Append bounded evidence; exclusively normal CLEANUP to DISPOSAL_PENDING after verified normal cleanup; otherwise evidence-only admission or Latch/transfer, never a terminal edge |
| Finalize | Common serialized final-write prerequisites AND the applicable single outcome-specific guard in section 5; no existing final | Atomically append the assigned terminal edge and immutable derived result, bind exact history/evidence and disable all new experiment execution; no fabricated projection |
| Invalidate/reconcile incident | Independent authenticated fact about a terminal, ambiguous or continuity-compromised run | Separate append-only incident and blocking disposition/validity record under established authority; never rewrite or reopen terminal history |

### 3.1 Exclusive phase-transition partition

The phase relation remains D4 as refined by D5b. This additional
admission partition assigns each permitted labelled phase edge to
exactly one closed operation. The edge must also satisfy the original
D5b allocation constraints and every operation-specific guard;
membership in this table alone is not sufficient. In this table F
means one of FAILURE, CANCELLED or EXPIRED. NORMAL never means a
generic success claim. The allocation observation is cumulative.

| Source phase | Label | Successor | Exclusive operation |
| --- | --- | --- | --- |
| PLAN | NORMAL | AUTHORIZED | Consume |
| AUTHORIZED | NORMAL | BOOT_VERIFIED | Bind instance and boot |
| BOOT_VERIFIED | NORMAL | RESOURCES_BOUND | Advance verified phase |
| RESOURCES_BOUND | NORMAL | GATED | Advance verified phase |
| GATED | NORMAL | PLACED | Advance verified phase |
| PLACED | NORMAL | PROBE_RELEASED | Observe release |
| PROBE_RELEASED | NORMAL | CLEANUP | Advance verified phase |
| CLEANUP | NORMAL | DISPOSAL_PENDING | Cleanup/disposition |
| DISPOSAL_PENDING | NORMAL | DISPOSED | Finalize |
| PLAN | F | REJECTED (NONE only) | Finalize |
| PLAN | F | DISPOSAL_PENDING (SUSPECTED or KNOWN) | Latch/transfer |
| AUTHORIZED, BOOT_VERIFIED, RESOURCES_BOUND, GATED, PLACED, PROBE_RELEASED | F | CLEANUP | Latch/transfer |
| CLEANUP | F | DISPOSAL_PENDING | Latch/transfer |
| PLAN, AUTHORIZED, BOOT_VERIFIED, RESOURCES_BOUND, GATED, PLACED, PROBE_RELEASED, CLEANUP | TAKEOVER | DISPOSAL_PENDING (SUSPECTED or KNOWN) | Latch/transfer |
| PLACED | RELEASE_UNCERTAIN | CLEANUP | Latch/transfer |
| DISPOSAL_PENDING | F | DISPOSED | Finalize |
| DISPOSAL_PENDING | F | DISPOSAL_UNCONFIRMED | Finalize |

Advance verified phase permits exactly its four listed NORMAL edges.
It cannot consume, bind, release, transfer, latch, perform cleanup
admission or terminate a run. In particular it cannot append
PLAN to AUTHORIZED without the atomic grant and owner-decision
consumption, AUTHORIZED to BOOT_VERIFIED without immutable instance
binding and prior intent, PLACED to PROBE_RELEASED without the
committed release intent and actual confirmed observation, or any
failure/cleanup/disposition/terminal edge reserved above. A wrong
operation/edge/label is rejected before mutation; the head, journal,
tombstone, effect slots and final result remain unchanged. A genuine
authenticated fault discovered by the supervisor still requires a
separate correctly admitted Latch/transfer or incident decision.

Admit PLAN, Allocation intent, Release intent and evidence-only or
incident operations do not advance a D4 phase. A fault at PLAN with
NONE or at DISPOSAL_PENDING can be latched without a phase advance
until its terminal edge and result are committed together by Finalize.
Latch/transfer may record a further applicable failure obligation
without a phase advance, but cannot preserve eligibility for normal
execution after failure. Where a nonterminal failure edge is required,
it takes only its assigned edge. CLEANUP to DISPOSAL_PENDING with
NORMAL requires actual normal cleanup evidence; an earlier latched
failure remains binding. A failed cleanup takes its F edge through
Latch/transfer, even though its successor is the same. No generic
phase-advance fallback for a dedicated operation's failed precondition.

All terminal phase edges belong exclusively to Finalize. Disposition
evidence may be admitted before it without changing phase. A prior
failure or failed terminal observation cannot be converted into a
NORMAL execution edge. In particular a late F fact in
DISPOSAL_PENDING can be latched there and then finalized using the
appropriate F terminal edge. A terminal DISPOSED edge with NORMAL
may coexist with earlier failure when independent disposal itself was
normal; the outcome is still FAILED. A nonpassing result may never
clear failure, consume again or restore an intent slot. No operation
can append another execution edge after the terminal commit.
Continuity loss cannot authorize an unavailable store mutation;
independent quarantine and outer disposal still apply under section 4.

### 3.2 Request identity and admission

Each operation has an exact reviewed request identity and exact content
identity. A repeat of the same authenticated request with identical
content and already committed result returns only an authenticated
read-only historical receipt, never new execution permission, a second
effect or a renewed deadline. A changed request under the same identity,
a reused source event, wrong run/grant/instance, wrong previous digest,
stale version, sequence gap or unknown prior commit cannot advance.
An exact known historical duplicate may be read even after the head
advanced; do not use that receipt to replay an effect. An ordinary
unauthenticated or malformed request is rejected without creating a
run or allowing denial of service through arbitrary failure latching.
A credible contradiction, missing required event or stale/late
authoritative observation for an active run must block normal progress
and trigger supervised failure/reconciliation, not be silently
discarded. A stale cancellation is a special case: an authenticated
applicable cancellation cannot be discarded just because its original
head version is stale. Resolve it against the current authoritative
run under serialized admission, latch failure once, never change the
scope or extend the deadline. The response is not a cancellation
acknowledgment until that decision is durably established; meanwhile
stop local effect dispatch and enforce the independent outer boundary.
A duplicate request must not mutate the version or journal a second
execution event. No out-of-order buffer can hide missing mandatory
facts; require authenticated complete source closure before success.

## 4. External effects, cancellation and restart

A committed intent reserves the only permitted allocation or release
operation slot. It does not assert dispatch, success, failure or
nonexistence. Record an explicit monotone effect status (no intent,
committed intent, observed outcome or uncertainty); once an intent
exists its slot is spent even if the action might never have occurred.
The first lab has no external effects. For a real implementation the
reviewed supervisor/manager boundary must prove exclusive fenced
dispatch, a one-way single-use gate, bounded transport, fixed target
and action, and a fresh authority/time/cancellation check at the
actual effect boundary. No generic outbox retry, replayed message,
automatic worker restart, release retry or second create. A store
lock, a lease timestamp or an intent row alone cannot fence an old
executor or revoke an already sent external request.

Before allocation the durable consumption and intent must both be
confirmed in the authoritative continuity domain. Derive a single
fixed operation identity from that approved run/slot; reconcile
ambiguous create using only independently authenticated control-plane
evidence for the reviewed scope. A provider idempotency feature can
support reconciliation only after its scope, durability and exact
identity semantics are separately verified; it is not assumed or
a license to retry creation. Known/suspected resources, including
partial create, require independent reconciliation. No normal
authorization after an unexpected resource in PLAN.

Before actual release, final readiness and placement checks must
still be fresh in the stable D2b/D4 gate window, and the trusted
one-shot gate owner must serialize cancellation, expiry, failure and
release. Latch cancellation/expiry/failure before new release intent;
if intent already committed, recheck at the effect boundary and
prevent dispatch if possible. Cancellation, crash, fence loss,
ambiguous send/receive or unknown acknowledgment between intent and
confirmed observation is failure, possibly RELEASE_UNCERTAIN; never
infer that release did not occur. No resending the gate message or
treating a persisted intent as work to resume. Independently close or
revoke gates and dispose according to D4. If a race permits the action
to have occurred, record uncertainty/failure, not a successful denial
probe. The actual atomic gate handoff, clock/time and cancellation
protocol are still unselected and require independent implementation
proof; the database cannot make guest or provider actions atomic.

| Observed boundary on recovery | Mandatory conservative response |
| --- | --- |
| Before transaction commit, known rollback | No authority from that attempt; read current trusted history; no effect |
| Commit acknowledged, no effect intent | Preserve consumed grant; no new grant; a restarted active experiment is failed, no resume of execution |
| Commit response lost or ambiguous | Freeze effect dispatch; resolve exact request/commit identity from authoritative store with continuity; no new effect or retry inferred |
| Intent committed, crash before dispatch or unknown dispatch | Slot remains spent, mark uncertainty/failure, reconcile; no automatic dispatch even if non-execution seems likely |
| External request sent, response lost, partial allocation or release | Treat as possibly executed, independent resource/gate reconciliation; no retry or replacement instance |
| Outcome observed but not durably recorded | Reacquire authenticated independent facts if safe; missing mandatory evidence blocks success; fail active run on restart, never reconstruct success from guess |
| Durable normal observation, later crash/fence loss | Preserve historical fact and consumed slots; fail active experiment, dispose; no resume or restart of child |
| Cleanup/disposal interrupted or ledger unavailable | Stop all work; external supervisor independently disposes/reconciles exact owned resources; unknown disposition blocks reuse and success |
| Final commit acknowledgment lost | Read exact existing immutable terminal record under continuity; do not finalize again or issue work |
| Store recreated, restored, cloned, corrupted or continuity uncertain | Quarantine authority and outstanding effects, no fresh consumption or release; separate incident resolution required |

Choose conservative no-active-run-resumption for the first lab and
first real fixed experiment. Recovery of a committed historical
receipt is not resuming a run. An independent supervisor failure
must not leave the guest with durable release authority. If the
store cannot accept a failure event, disable effect dispatch through
the separately enforced outer control boundary and preserve a
blocking continuity incident. Establish and test how that boundary
remains effective even if the store or guest is inaccessible. Actual
resource disposal must not wait for a successful ledger write; an
independent disposal action uses only the already authorized owned
resource scope and cannot create, release or declare success. If
disposition evidence cannot be admitted, result is unknown/blocked,
not a fabricated failed-disposed or pass.

## 5. Evidence admission and terminal closure

The journal is the source of truth; the run head is a derived,
transactionally maintained summary, never a caller-provided prior
state. On readback/recovery verify the entire bounded history,
contiguous sequence, record identities, immutable bindings, unique
tombstone, effect slots, authenticated sources and external continuity.
Check the head against the reconstructed facts; corruption, omission,
mismatch or ambiguous history blocks authority. A digest chain alone
does not detect truncation to an old valid prefix without independent
continuity. Store access controls, protected backups, recovery,
key revocation, source sequence and time authorities must be separately
reviewed. Preserve a bounded private evidence record only as authorized;
no raw sensitive records in this public repository or public CI.

Bind every actual observation to the exact run/grant/envelope and,
after allocation, the independently established instance/boot and
the relevant live owned objects, phase, operation and observation
window. Before instance binding, only specifically allowed
preallocation/supervisor reconciliation facts may omit that binding.
Manager/worker-supplied identities, success words, timestamps,
sequence numbers or claims are not independent expectations. Compare
the canonical D5a instance-binding record using
verify_evidence_binding with the original independently derived
expected envelope and the supervisor's separately nominated instance
reference. Verify actual D1-D3 and D4 evidence acquisition and
freshness separately; equality cannot replace it.

The authoritative journal includes intent, evidence, failure and
disposition records that do not each advance a D4 phase. A future
reviewed prefix-admission validator must enforce the D4/D5b labelled
phase relation and monotone facts at every mutation. D5b itself
classifies only a complete tuple of one through nine phase events.
Its incomplete exception is not prefix approval. At finalization,
project the *entire* admitted history into its one ordered phase-event
sequence, using the independent original run/grant identity; do not
accept a submitted transcript, discard a failure, collapse conflicting
events into NORMAL, fabricate missing evidence, or relabel uncertain
release as a normal edge. A sticky failure recorded outside a projected
phase edge is still binding. If the full history cannot be represented
faithfully in the closed D5b grammar, no passing outcome; separately
record a blocked/failure disposition with actual independent evidence.
Do not modify D5b to accept arbitrary caller state or infer authority.

### 5.1 Common final-write prerequisites

Every Finalize operation requires independently established authority
and continuity, a verified authoritative run/history and current
serialized head version/digest, an authenticated supervisor decision,
the exclusive terminal edge and its outcome-specific evidence, no
existing final result, and capacity for the atomic final record.
Serialize finalization, failure/cancellation admission and any closure
decision against the same authoritative head. Reconstruct the applicable
facts and preserve immutable approvals, consumed grant/owner-decision
tombstones, spent intent slots, cumulative allocation history and
all failure/cancel/expiry flags. Permanently disable new experiment
execution and record outstanding effects/disposal obligations truthfully.
Atomic final-write admission is not proof that an external action has
stopped or that every effect is accounted for. A stale snapshot cannot
finalize. No final ledger write can be inferred while authority,
continuity or integrity of the committed history is unavailable;
independent quarantine and outer disposal remain required.

A successful closure cut and a failed/incident closure are distinct.
For a nonpassing final record it is sufficient to establish the
authenticated facts for that outcome, including an independently
recorded failure or uncertainty and the applicable disposition status.
Do not require success-only evidence, normal cleanup, absence of
failure/expiry, or closure of every success evidence window as a
common guard. Explicitly record missing facts and unresolved obligations.
The independent supervisor may continue authorized outer disposal
or incident reconciliation after execution has been disabled. A
failure/incident closure closes execution, not necessarily every
resource incident or evidence question.

### 5.2 Exclusive outcome-specific finalization

Derive the result from verified history and independent evidence, never
a caller-selected classification. In the matrix F has the meaning
defined in section 3.1. All rows require section 5.1; the success-only
conditions in the PASS row are not required for the other rows.

| Outcome | Permitted terminal edge | Additional required facts | Retained obligation |
| --- | --- | --- | --- |
| PASS | DISPOSAL_PENDING / NORMAL / DISPOSED | Successful closure cut as defined below; one consumed grant, one confirmed normal release, normal cleanup, independently confirmed disposal, complete faithful D5b projection yielding SYNTHETIC_PASS_PATH, no failure or uncertainty anywhere | Immutable history/result; no further experiment |
| FAILED with confirmed disposition | DISPOSAL_PENDING / NORMAL or F / DISPOSED | Durable sticky failure and independent confirmation of exact instance and associated resource disposal, or independent reconciliation establishing noncreation/no remaining run resources; NORMAL here describes disposal only, not the run | Preserve all failures, missing success evidence, spent slots and confirmed disposition; never promote |
| DISPOSAL_UNCONFIRMED | DISPOSAL_PENDING / F / DISPOSAL_UNCONFIRMED | Durable sticky failure and disposition not independently confirmed, including uncertain or partial creation, or missing/contradictory disposal evidence | Blocking independent disposal/reconciliation incident; no reuse or successful result |
| REJECTED | PLAN / F / REJECTED | Durable sticky failure, no committed consumption for this run, no allocation intent, and independent assurance of no attempted, known or suspected allocation | No execution, no reissue or reuse of the rejected approval/run/grant; never a successful result |

After consumption, even failure before allocation intent with NONE
requires cleanup/disposition reconciliation; it cannot use REJECTED.
If independent evidence confirms noncreation and no remaining run
resources, FAILED with confirmed disposition is available after the
permitted failure/cleanup progression to DISPOSAL_PENDING. If
disposition is not independently established, use DISPOSAL_UNCONFIRMED
instead. Unexpected possible allocation in PLAN takes the designated
failure or takeover edge to DISPOSAL_PENDING, not REJECTED. Later
confirmation of noncreation or destruction does not erase the
allocation/intent history. Do not invent a successful cleanup or
release observation to get to a final result. A required failure must
be durably latched before a nonpassing terminal write. If the full
verified history cannot be projected faithfully to a D5b terminal
sequence, do not manufacture a terminal phase edge or PASS: keep
execution blocked and record the independently supported failure or
unknown disposition in a separate incident record under established
authority. Invalid or unavailable authoritative history cannot itself
establish disposal or eligibility for a final ledger mutation.

### 5.3 Successful closure cut (PASS only)

For PASS, establish the reviewed authoritative closure cut: all
experiment effects irrevocably disabled and accounted for, actual
independent disposal evidence for the exact created instance and
associated resources, actual role exit/reap and normal cleanup, all
mandatory source/evidence windows closed and reconciled, no missing
or queued relevant facts, no cancellation/expiry/failure or uncertainty,
and trusted deadline policy satisfied. Verify positive control,
worker denial and unchanged protected state per D4, as well as the
actual identity, provenance and live-evidence predicates. The
independent supervisor, not the manager, establishes disposition and
outer closure. Expiry/cancellation relevant to the experiment through
the closure cut prevents success. Use a reviewed trusted time/order
protocol to establish the cut, not client time or asynchronous queue
emptiness. The synthetic lab assumes closed, independently nominated
facts and does not prove this protocol. Only a future fully reviewed
operational implementation could derive D4 PASS; the local lab may
return a clearly synthetic classification only. Any missing mandatory
fact prevents PASS, not the recording of a supported nonpassing
outcome under the matrix.

After the terminal commit no more execution transitions or new
experiment effects. A later independently confirmed disposition for an unconfirmed run
belongs to separate incident reconciliation and cannot promote it
to PASS. If credible later evidence contradicts an earlier closure
or reveals a relevant pre-cut failure/cancellation, latch a separate
irreversible validity incident, withdraw reliance on the historical
result and quarantine affected authority; do not mutate the original
result or claim that a historical PASS remains currently valid. A
genuine after-cut cancellation cannot reopen the experiment, renew
a grant or cause work. Distinguishing pre-cut from after-cut requires
the separately reviewed authenticated order/time mechanism; uncertainty
blocks reliance. Subsequent independent resolution may close the
cleanup incident but cannot erase failed history, reauthorize the
same grant or restore a withdrawn passing result.

## 6. Bounded offline review model

The following deliberately reduced normal checkpoint ladder is a
static review aid, not the D4 state machine or an executable protocol.
READY compresses the intervening verified D4 phases; the full actual
history and evidence remain required. Every normal step assumes
current continuity, current version, no latched failure and all
relevant independently nominated prerequisites. The final normal
step additionally requires confirmed cleanup, independent disposition,
complete closure and no outstanding uncertainty.

| Checkpoint | Abstract operation | Next checkpoint |
| --- | --- | --- |
| PLAN | CONSUME | CONSUMED |
| CONSUMED | ALLOC_INTENT | ALLOC_RESERVED |
| ALLOC_RESERVED | READY | READY |
| READY | RELEASE_INTENT | RELEASE_RESERVED |
| RELEASE_RESERVED | RELEASE_CONFIRMED | RELEASE_OBSERVED |
| RELEASE_OBSERVED | CLEANUP_OK | CLEANED |
| CLEANED | DISPOSAL_OK | DISPOSED |
| DISPOSED | CLOSE_EVIDENCE | CLOSED |
| CLOSED | FINAL_PASS | PASS_RECORDED |

For bounded review, enumerate this ladder from PLAN with an initially
unspent grant, no allocation/release intent and no failure. An
abstract FAIL at any nonterminal checkpoint permanently disables
normal advancement. An abstract CONTINUITY_LOST also latches failure
and disables store-based advancement, including success. Independent
RECONCILE may establish disposal/no-resource evidence for a failed
path; this is a nominated external fact, not store availability.
With continuity intact a failed run may record a failed result after
reconciliation or record unconfirmed disposition without it. Only PLAN
before consumption can record REJECTED, and only with independently
verified absence of any attempted, known or suspected allocation.
After CONSUMED, even an independently confirmed no-attempt case
requires cleanup/disposition reconciliation, never REJECTED.
No terminal execution continuation; separate invalidation of
historical PASS on a later contradiction is not an execution step.
For review of concurrency, exercise two competing run identities
against one grant key, version compare-and-set, historical identical
receipt versus conflicting duplicate, and rollback/unknown commit
without a second effect. Also enumerate every D5b labelled phase edge with its allocation
observation, assign it to the exclusive operation in section 3.1,
and attempt it through every other operation. Reject all generic
Advance verified phase requests for dedicated edges without mutation.
Check the four outcome rows of section 5.2 separately against the
common final-write prerequisites and PASS-only closure predicates.
In particular: PLAN failure with independent no-attempt evidence;
consumption followed by failure before allocation and independent
noncreation reconciliation; and committed allocation intent followed
by failure with unconfirmed disposition. Each appropriate nonpassing
result must remain reachable without satisfying PASS-only guards.
On the same facts PASS must be impossible. Unavailable continuity
blocks every final ledger write, including a failed/unconfirmed result,
but does not disable independent outer disposal. These small abstract
checks verify consistency of the stated guards and counterexamples,
not database isolation, authentication, durable storage, external
dispatch, anti-rollback, source closure or real cancellation races.

## 7. Required next local synthetic persistence lab

Select an exact candidate storage engine and configuration, canonical
record grammar and fixed local test boundary in a new separately
reviewed implementation slice. Keep existing D5a/D5b code unchanged
unless a specific separately reviewed compatibility change is needed.
The lab may use only an explicitly disposable local store with
synthetic data and no live credentials, provider, network service,
privileged action, VM or actual release. It must not be used by the
scanner or runtime. No operational authority from test success.
Engine/version, durability settings, process and storage assumptions,
test isolation, deletion of disposable fixture data and recovery
limits must be recorded. Distinguish process crash/reopen from
machine power-loss durability or anti-rollback proof; do not claim
the latter based on the former. Use independently opened connections
and separate disposable processes where needed, bounded waits and
deterministic barriers/fault hooks, not a timing-only race test.

| Required lab acceptance | Minimum negative/positive evidence |
| --- | --- |
| Immutable enrollment and one-use authority | Exact synthetic D5a binding; wrong approval/run/grant/role/artifact/instance, reused grant across different runs, reused owner decision, conflicting duplicate; single successful consumption at most |
| Atomic mutation and ordering | Two independent competing connections/processes; same-version race, stale head/digest, missing/reordered event, exact receipt lookup, conflicting source identity, uniqueness race across runs; no torn journal/head/tombstone; generic phase advance for every reserved edge rejected without head/journal/tombstone/effect/result mutation, exclusive dedicated operation still requires its guards |
| Crash and commit ambiguity | Kill disposable process before/after actual commit and before response; reopen independent connection/process, verify exact committed state or known rollback; no duplicate consumption or intent after retry/reopen |
| Fixed intent slots | No intent before committed consumption, one allocation and one release slot, precondition failure/cancel/expiry before intent, lost acknowledgment/uncertain effect after intent; synthetic effect counter never increments twice, no real dispatch |
| Sticky failure and closure | Failure/cancellation before/after intent, stale authenticated cancellation resolved against current head, failure vs finalization race, missing source closure, missing cleanup/disposition, late contradiction, terminal follow-up rejection; all four outcome-specific final-write guards, rejection only pre-consumption, consumed/no-attempt failed-disposed after independent reconciliation, missing disposition unconfirmed, same-fact PASS rejection, all ledger finalization blocked on continuity loss; failed history cannot become synthetic pass |
| Readback and recovery | Full exact reconstruction; mismatched head, gap, corrupt record, altered binding, restored/cloned/empty store and unknown continuity simulated or detected as blocking; no assertion of real rollback resistance without separate external authority proof |
| Boundedness and diagnostics | All grammar/size/type/sequence/limit edges, full ordinary quota and reserved emergency capacity, injected storage/commit failure, bounded waits; no sensitive data in diagnostics or external operations; fail closed |
| Verification | Actual focused local results and exact hashes, independent review, then real existing Branch/PR/Main gates; no new privileged CI operation or downstream pin |

This is a design acceptance only. Separate later gates must establish
authenticated owner/reviewer authority, immutable artifact and
installation/boot provenance, actual independent evidence acquisition
and D5a/D5b integration, durable transactional and anti-rollback/fencing
behavior, trusted time and cancellation ordering, effect ownership,
actual provider/instance reconciliation and independent outer disposal,
and real separated-UID launch/permissions/reap/resource-boundary proof.
The original D4/D5a/D5b and D1-D3 restrictions remain mandatory.
No actual database, engine, keys, provider, account, server cost,
manager implementation, scanner activation, profile change, downstream
pin, protection write, release or deployment is selected or authorized
by accepting D5c.


## 9D5d. Synthetic local persistence implementation

The separate [local persistence lab](CGROUP-PERSISTENCE-LAB.md) records
the candidate storage configuration, synthetic authority boundary,
transaction/recovery tests and remaining operational gates. Its exact
acceptance status and evidence are maintained in Issue #56. This link
does not change the D5c contract or authorize operational use.
