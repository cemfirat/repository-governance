# D5h2 — authenticated historical receipt lab

This disposable fixture implements the read-only duplicate case in D5c §3.2
for previously acknowledged D5h1 ADVANCE and LATCH operations. Its result
describes one historical journal position. It grants no execution, approval,
current validity, recovery, closure or disposal authority. Issue #56 tracks
review and acceptance.

## Ownership and lifetime

The trusted test harness supplies a dedicated open LabStore, stable expected
envelope, actors and independently nominated Current to HistoryFixture. It
routes publish, admit and historical through that one wrapper. Only an exact
Submission goes to historical. The harness must never expose private state,
connection or raw admission methods to a guest. One nonblocking lock covers
all three wrapper operations including the interval between a successful
D5h1 return and insertion into the private archive. This is local serialization
within a trusted process. It cannot fence other processes or detect a rollback
of all independent trust inputs.

Only a successful D5h1 acknowledgment populates an entry. The fixture retains
the original verified frozen inputs and receipt in memory for this owner only.
For LATCH the irrelevant approval pair and approval context are discarded.
Supply approvals=None for a LATCH lookup. ADVANCE requires all original signed
bytes. Current eligibility cannot be inferred from prior signatures.

The archive is bounded by the D5d global journal limit. Every new entry
requires a distinct committed request, so that limit cannot be exhausted
before the journal under normal operation. No eviction or replacement occurs.
A missing archive or full archive skips insertion without gating admission.
Missing entries, restart, raw seeding and unconfirmed commits cannot be
recovered via this API. A lost response after in-process acknowledgment is
distinct from a missing D5d acknowledgment. Existing D5h1 reconciliation
blocks and unresolved clock conflicts deny lookup. Independently managed
negative admission and outer disposal must remain available outside it.

## Read and verification

1. Match the exact submitted bytes to the private entry, including each
   ADVANCE approval field. Repeat D5h1 derivation using the historical
   nominations and source signature. Match immutable scope.
2. Reject a connection already in a transaction. Read one full D5d snapshot
   with the owner's latest acknowledged witness, including journal replay,
   relational projections and live run head. This snapshot is the read's
   point of consistency. A later external commit is outside that snapshot.
3. Locate the next global revision after the retained admission witness.
   Check its predecessor digest, exact canonical request and derived evidence.
   Verify the previous same-run head separately. A stale cancellation may
   reference an earlier signed position. Its committed version follows the
   actual serialized head.
4. Reconstruct the D5d position fingerprint and compare the entire receipt
   with the acknowledgment. Both supported operations are nonterminal.
   Return a new receipt with historical=True. Never install that position,
   call apply on a miss, extend a deadline or clear a block.

## Verification

Run the repository security unittest discovery on the supported Linux runner.
The history module reuses the accepted admission test fixture's key setup and
packet helpers. It includes real SQLite read-only and contention checks,
two-run positions, tamper and replay cases, actual ephemeral signatures,
competing calls and controlled hook/acknowledgment faults. Capacity injection
uses a reduced bound. Fault injection models trusted harness failures and
does not demonstrate machine crash recovery. No durable archive, external
clock, provider call, service, workflow or deployment is introduced.
