# Synthetic local persistence lab (9D5d)

**Status:** implementation candidate; acceptance is recorded in Issue #56
against exact reviewed Git objects and actual test evidence.

This lab implements the local synthetic boundary specified by the
[accepted durable-authority contract](CGROUP-DURABLE-AUTHORITY.md).
It preserves the existing D5a envelope equality and D5b whole-transcript
classifier. It is not a supervisor service, a provider integration, a
scanner caller, a process launcher or an operational authorization store.

## Candidate storage and failure model

The candidate uses Python's standard-library `sqlite3` interface with a
local file inside an explicitly disposable fixture directory. No database
server, downloaded extension or additional Python package is required.
The initial local implementation environment is Python 3.12.16 and SQLite
3.55.0 on Linux x86_64. Each test report must record the actual Python and
SQLite runtime versions; another runtime is separate execution evidence,
not evidence that the first environment was used again.

The implementation uses explicit `BEGIN IMMEDIATE` transactions and the
following fixed connection configuration. Settings are read back on each
connection; unsupported engines or mismatches fail closed. SQLite 3.37.0
or newer is required for the fixed
[STRICT table schema](https://www.sqlite.org/stricttables.html). This minimum is
an interface requirement; the actual engine used remains execution
evidence rather than an inferred version.

| Setting | Required value |
| --- | --- |
| Journal mode | `DELETE` |
| Synchronization | `FULL` (`2`) |
| Foreign keys | Enabled (`1`) |
| Trusted schema | Disabled (`0`) |
| Busy timeout | 250 ms |
| Page size / maximum pages | 4,096 bytes / 512 pages |
| Memory mapping | Disabled (`0`) |
| Temporary storage | Memory (`2`) |
| Page-cache target | 1,024 KiB (`cache_size=-1024`) |

Connection-level SQL size, value length, column, expression-depth and
attached-database limits complement the much smaller application bounds.
The engine page limit is a local connection limit, not a protection
against another authority replacing or modifying the fixture file.

SQLite permits only one writer at a time; the
write transaction obtains that serialization boundary before reading the
head and checking the request. An explicit rollback handles failed
mutations, and a committed receipt is returned only after commit.
See the primary [SQLite transaction documentation](https://www.sqlite.org/lang_transaction.html),
[PRAGMA reference](https://www.sqlite.org/pragma.html) and
[Python sqlite3 reference](https://docs.python.org/3.12/library/sqlite3.html).

The demonstrated failure model is disposable process termination and
independent reopen on the local filesystem. Tests do not simulate machine
power loss or establish guarantees of a storage device, filesystem,
virtualization platform or network filesystem. SQLite durability settings
are configuration evidence, not power-loss proof. There is no claim of
administrator-resistant storage, real authentication, trusted clocks,
external fencing or protection against restoring an older valid store.

## Synthetic authority boundary

The fixture supervisor independently nominates expected D5a bindings,
distinct owner and reviewer facts, operation-specific evidence and
continuity. These are explicit assumptions of the lab. Matching reference
strings, hashes, stored Boolean facts and successful tests do not establish
their real-world authenticity. The immutable accepted D5c contract remains
the source of all operational requirements and later gates.

Peer database connections in the same nominated supervisor session are
distinct from recovery after an interrupted active experiment. The latter
must disable normal progression and require failure/reconciliation;
reading an immutable historical receipt does not authorize resumption.

## Required persistent invariants

The journal is the source of truth. Reading a valid hash chain is not
enough: replay must reconstruct the exact derived head and compare every
associated reservation, consumption tombstone, instance, effect slot and
final result. The ordinary request path cannot overwrite an old record,
clear a failure, recycle an identifier or manufacture an absent event.

| Record boundary | Required invariant |
| --- | --- |
| Admission | Reserve run, grant and owner decision globally before consumption; even a rejected PLAN keeps those bindings. |
| Consumption | One atomic consumption tombstone, phase event and head update; no grant transfer or second consumption. |
| Ordered mutation | Exact current version/digest and contiguous source/journal progress; one mutation, one journal row, version incremented once. |
| Request receipt | An exact committed duplicate is a historical read only, including after later mutations; conflicting reuse never mutates. |
| Instance | D5a equality against independently nominated expected envelope and instance; one immutable binding. |
| Intent slots | At most one allocation and one release intent; a committed slot stays spent through uncertainty, failure and recovery. |
| Phase ownership | Only the four D5c-assigned NORMAL edges use generic advancement; dedicated authority/effect/terminal edges retain exclusive operations. |
| Failure | Cancellation, expiry, failure and uncertainty remain sticky even when no phase event represents a same-phase observation. |
| Recovery | No automatic active execution resumption or intent dispatch; exact historical readback remains distinct from new authority. |
| Final result | Derive the synthetic result from the entire verified history and outcome-specific evidence; no caller-selected PASS. |
| Incident | Later contradiction irreversibly withdraws reliance without rewriting the terminal history or promoting its result. |

All input and encoded record bounds come from the accepted lab contract:
4,096 bytes per record; closed canonical ASCII JSON and exact scalar types;
32 ordinary and 4 reserved failure/disposition journal rows per run;
at most 9 projected phase events; at most 2 run and 2 grant identities per
fixture; positive 32-bit sequence/version values with zero reserved for
the initial head. Bounds reject excess before authority is mutated.
Exhausting even reserved capacity does not establish a result or authorize
execution. Actual independent disposal is outside this lab.

## Four separate terminal guards

Every terminal write requires established nominated continuity, complete
verified current history, an admitted supervisor decision, a permitted
terminal edge, capacity and no prior final. Successful closure evidence
is specific to the passing outcome.

| Synthetic result | Additional evidence and history |
| --- | --- |
| PASS path | Complete faithful normal D5b projection, consumed grant, confirmed normal release and cleanup, independent disposition and all nominated successful closure facts; no failure or uncertainty. |
| Failed with confirmed disposition | Sticky failure plus independent disposition/noncreation reconciliation; missing success-only facts do not prevent this result. |
| Disposal unconfirmed | Sticky failure and no independent disposition confirmation; the unresolved disposal obligation remains visible. |
| Rejected | Failed PLAN before consumption, no allocation intent and independent assurance of no attempted, known or suspected allocation; identifiers remain reserved. |

In particular, consumed authority followed by failure before allocation
cannot become REJECTED. It requires the permitted failure/cleanup
progression and disposition reconciliation. A failed intent without
confirmed disposition cannot become a passing or disposed result.
Unavailable continuity blocks all four final writes.

Disposition admission is restricted to DISPOSAL_PENDING and the exact
applicable instance nomination. An earlier preallocation observation of
no resources cannot become disposition evidence for a later-created
instance. Accepted instance identities remain unique across both runs,
including after terminal completion. If later authoritative facts increase
allocation knowledge, the previous disposition observation remains in the
journal but no longer confirms the expanded resource situation. Fresh
independent reconciliation is required for a disposed result; without it,
the result remains disposal-unconfirmed. Current nominated failure,
cancellation, expiry, uncertainty or contradiction facts block normal
operations and PASS even if the same evidence also contains positive
eligibility facts; the fault requires its proper separate admission.

An active contradiction has its own `LATCH/CONTRADICTION` admission. It
projects a D5b FAILURE and keeps that failure sticky while invalidating
current closure, disposition and no-attempt assurances. The contradictory
fact and earlier observations remain in the journal. A pre-consumption
PLAN therefore needs fresh `CLEANUP/NO_ATTEMPT` evidence before REJECTED;
DISPOSAL_PENDING needs fresh disposition evidence before a disposed
result. After a terminal result, contradictions use the separate incident
operation and leave the original terminal record unchanged.

## Lab interface and independent nominations

The public test interface is `security_cgroup_store.LabStore`. Creation is
explicit and exclusive in an empty private fixture directory; opening an
existing store never creates a replacement. The fixed filename is
`authority.sqlite3`. There is no command-line service or dispatch loop.

`apply` accepts one bounded canonical request together with an independent
D5a `ExpectedEnvelope`, a nominated `Evidence` object and a current
`Witness`. The request is not allowed to supply its own trusted evidence.
`read` and `snapshot` require continuity too and validate reconstructed
history. Receipts identify the committed request, run/version/digest and
global committed position; a historical receipt does not update a newer
external position or permit another effect.

The synthetic witness binds store identity, epoch, global revision and
digest, plus explicit availability. Every mutation serializes comparison
with the current nominated position before committing the next one.
Two writers competing from one position cannot both commit. The test
supervisor retains the witness independently of the disposable database.
A restored older database therefore conflicts with a retained newer
witness. Genesis also binds the canonical fixture pathname and local
device/inode identity, so a simple copied or recreated fixture fails
readback. These are local consistency checks. Restoring an older valid
store in place while also rolling back its external witness is not
distinguishable by this mechanism. Tests must not label these checks as
real anti-rollback or fencing protection.

Evidence binds run/grant/envelope, the applicable instance, distinct
owner/reviewer actors, source identity/epoch/sequence, an evidence identity
and a sorted closed set of nominated facts. Source progression is global
within a source epoch; an exact historical duplicate is the only
read-only exception to new-event sequence admission. A stale applicable
cancellation still uses current trusted continuity and current source
progress; it can resolve a stale run version against the serialized head.

A session identifier is an independent synthetic nomination. A new
session cannot continue normal execution of an existing active run.
Its recovery operation durably latches failure first. Explicitly opening
a peer with the same independently nominated live session is a
concurrency fixture, not evidence that a restarted real supervisor can
reuse a session credential. This lab does not detect process death or
authenticate a session merely from its identifier.

Fault hooks at `before_commit` and `after_commit_before_ack` are test
instrumentation only. The after-commit test can transmit the actual
committed receipt to the independent test parent before terminating the
child. That permits exact crash/readback tests without treating whatever
the reopened database says as the independent continuity witness.

Historical duplicate identity includes the entire canonical request and
the independently nominated Evidence content. Reusing an unchanged raw
request with changed facts, actors, envelope, instance or authentication
nomination cannot recover a successful historical receipt as if the
source event had not changed.

The request grammar has exactly `schema`, `request_id`, `run_id`,
`grant_id`, `operation`, `version`, `previous`, `source_id`, `source_epoch`,
`source_sequence`, `evidence_id` and `data`. Only the operation's declared
data members are permitted. Requests use sorted compact ASCII JSON with
no duplicate members, unknown fields, noncanonical alternative encodings
or implicit Boolean/integer conversions. Journal records additionally
bind the nominated session, complete evidence and previous global digest.
The implementation stores immutable journal, reservation, tombstone,
result and incident rows with inserts only. Current heads, source progress
and monotone effect status change through guarded updates in the same
transaction; replay compares their complete relational projection.

## Verification and adoption

Fixtures use synthetic identifiers and private temporary directories.
Separate disposable processes and bounded synchronization points exercise
actual commit boundaries. All temporary process and storage cleanup must
complete even when an assertion fails. Tests must identify skipped or
unavailable evidence explicitly; a missing tool is not a passing test.

Run the focused lab suite from the repository root:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover \
  -s tests -p 'test_security_cgroup_store*.py' -v
```

The existing security-policy discovery already includes both new test
modules. Its command remains unchanged:

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover \
  -s tests -p 'test_security_*.py' -v
```

Exact results, runtime readback, unavailable local tools and immutable
candidate hashes belong in the canonical Issue #56 acceptance record.
They must not be inferred from these commands or from this document.

Before a verification branch is published, record the exact implementation
and test blobs, actual focused local results and an independent review.
The existing exact-head Branch CI, separate PR CI, protected merge,
identical merged-tree readback and separate Main CI remain mandatory.
No additional CI job or privileged operation is introduced by this lab.

Future gates still have to establish authenticated actors and evidence,
trusted time and closure ordering, external continuity/fencing, real
provider/instance reconciliation, independent disposal and the separated
runtime roles prescribed by D1-D4. This candidate selects a disposable
local test implementation only; it selects no operational deployment,
server, account, credential, provider, budget or downstream adoption.
