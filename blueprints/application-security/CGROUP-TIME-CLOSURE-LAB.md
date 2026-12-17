# Synthetic time, registry and source-window lab (9D5g)

**Status:** implementation candidate. Exact review and acceptance are
recorded in Issue #56, not inferred from this document or a green test.

This continuation of [D5c](CGROUP-DURABLE-AUTHORITY.md),
[D5d](CGROUP-PERSISTENCE-LAB.md), [D5e](CGROUP-APPROVAL-LAB.md) and
[D5f](CGROUP-SOURCE-EVIDENCE-LAB.md) is a dormant, bounded offline
model of the time/revocation/source-closure boundary. It checks equality
and conservative ordering of independently nominated fixture evidence.
It neither obtains trusted time nor authenticates a real registry,
source closure, event or external service. No new operational authority,
ledger admission, PASS, effect, resource disposal or execution permission.
[D1-D4](CGROUP-MANAGER-LIFECYCLE.md) remain mandatory.

## Independent fixture trust

The supervisor nominates a stable `Anchor` independently of submitted
registry, cut and event data. It includes a `Scope` (authority and epoch,
run/grant, envelope digest, historical closure-head version/digest,
clock epoch, not-before and exclusive expiry), an independently acquired
current clock sequence and interval, the current registry revision and
exact digest, and the exact digest of a separately acquired cut. A late
negative uses the same historical closure scope and an independently
nominated historical cut, fresh current registry/clock anchor, and the
separately nominated digest of the credible relevant late event.

These are **synthetic external trust inputs**, not values that the
implementation may derive from the evidence being checked. The module
cannot establish their independent acquisition, signature, truth,
authority, freshness against the actual outside world, or continuity
across calls. Stable immutable fixture nominations and trusted local
module integrity are assumed. The real authenticated clock, current
registry and revocation/rotation authority, mandatory-source inventory,
source-owned closure attestations, independently observed event content,
serialized revalidation and external anti-rollback/fencing mechanisms
remain unimplemented. If the caller restores or fabricates both the
anchor and the evidence, local consistency cannot distinguish them from
original nominations. D5e and D5f signature predicates remain separate;
this module is not their integration or a shortcut around them.

The `Registry` binds the exact scope digest, revision, sample clock
sequence, sample lower tick and exactly three `Source` entries, in
fixed role order DISPOSITION_OBSERVER, RUNTIME_OBSERVER, SAFETY_OBSERVER.
Each source has a source ID/epoch, actor ID, role, pinned key SHA-256,
validity interval and exact revoked boolean. Source IDs, actors and key
fingerprints must be pairwise distinct across these three entries.
This is not proof of actual key separation or enrollment; historical
owner/reviewer separation remains governed by D5e/D5f. A current
registry must match the independent revision and digest exactly. No
self-declared later revision, implicit renewal, or revocation fallback.

## Bounded grammar and ordering

All objects must have the exact frozen slotted dataclass type and all
required slots; all nested collections are exact tuples with fixed
sizes or bounded length. Reference IDs are 32 lowercase nonzero hex
characters; digests are 64 lowercase nonzero hex characters. Ticks are
exact uint32 integers, counters positive uint32 integers except a
window's last sequence (0..8). No coercion, arbitrary submitted object
callbacks, user JSON parsing, path or executable input. Canonical
hashing follows validation: compact ASCII JSON, sorted keys, exact
record fields, with the ASCII domain below, NUL, then canonical bytes.

| Domain | Material |
| --- | --- |
| d5g-scope-v1 | Scope fields |
| d5g-registry-v1 | Registry fields and complete ordered source tuple |
| d5g-cut-v1 | Cut fields and complete ordered window tuple |
| d5g-window-v1 | Object with scope_sha256, source_id, source_epoch and events (ordered full Event records) |
| d5g-late-v1 | Full independently nominated late Event |

These domain-separated SHA-256 commitments are not signatures. A
`Cut` binds the exact scope and registry digests/revision, clock sequence, closed
interval and exactly three `Window` commitments. A `Window` binds
source ID/epoch, last sequence and complete transcript digest. Events
bind scope, source ID/epoch/key fingerprint, sequence, evidence ID,
closed time interval, kind and opaque evidence digest. A dedicated
synthetic source epoch is assumed per run; each complete window starts
at sequence 1, is contiguous and ends at its independently nominated
last sequence, at most eight events per source and 24 total. An explicit
zero window requires the independently nominated empty transcript hash.
Zero windows, even for all sources, can match this completeness model;
that never establishes required D5c/D4 positive facts or successful
cleanup. Real globally shared D5d source progress, acquisition,
reconciliation and actual source-owned closure require separate proof.

The fixed lab constants are **synthetic ticks**, not seconds or a
selected production deadline policy: maximum interval width 2,
registry age 8 and closure age 4. Every interval is closed, with
lower <= upper. Clock ordering uses sequence and conservative
nonoverlap: an earlier cut must end at or before the current lower
bound; equal sequence requires exact same interval. A registry sample
must precede or equal the relevant clock sequence and its lower tick
cannot exceed the corresponding lower bound (same sequence requires
same lower tick). Freshness uses the current *upper* bound minus the
registry sample lower tick or cut lower bound, respectively. Unknown
order is not guessed. There is no wall clock call or temporal fallback.

`verify_closure` requires a historical cut whose entire interval lies
within the nominated experiment window, strictly before expiry. The
cut must be recent and its registry must be the exact current registry,
with the registry sample ordered at/before the cut. Every mandatory
source must be nonrevoked and have an eligible key at the cut and
through the current interval. Each event also requires the exact
nominated source/epoch/key and key eligibility over the event interval.
Even an empty source window must satisfy its own key checks. An event
must start at/after not-before, follow its own source's previous upper
bound and end at/before the cut's lower bound. Sequence gaps, extra,
missing, repeated or reordered events, repeated evidence IDs across
windows, source substitution and digest mismatch reject. Sources are
presented as contiguous blocks in fixed registry order; no inference
of global total order from independent source clocks is made.

The only nonnegative kind is `OBSERVATION`, an abstract opaque
reference, not proof of a D5f fact or positive authority. The closed
negative kinds FAILURE, CANCELLED, EXPIRED, TAKEOVER, RELEASE_UNCERTAIN,
RESTART and CONTRADICTION are restricted to the nominated safety role.
Any such event blocks a complete success-window match. Even a matching
recent historical cut read just after experiment expiry does not permit
new execution. Actual authoritative finalization, mandatory positive
facts and current admission remain separate. Success returns None,
never a receipt, D5d Evidence, SOURCE_CLOSED or PASS token.

## Late negative facts: separate from success closure

`classify_late_negative` accepts a separately nominated exact credible
relevant negative event, the independently retained historical cut and
fresh current anchor/registry. It does not require the old registry to
still be current, complete historical success transcripts, all unrelated
source keys to remain eligible, current positive approvals, a recent
historical cut, or a currently unexpired experiment. The historical cut
must still match the nominated digest, exact scope and original deadline;
the current nominated safety source key must be eligible/nonrevoked over
the event and current intervals. The current registry revision cannot precede the historical revision;
equal revisions require exactly the same registry digest. In this lab
each distinct snapshot (including changed sample time) requires a new
revision. The current registry sample must also be consistent with the
historical cut in their common clock epoch: an earlier clock sequence
requires observed_tick <= cut.lower; an equal sequence requires exact
observed_tick == cut.lower; a later sequence requires observed_tick >=
cut.upper. A conflicting or overlapping sample raises TIME_ORDER before
any late classification, including contradiction or cancellation. A
higher registry revision cannot resolve conflicting clock order. This
does not require the historic registry to remain current. These are
relative consistency checks, not external monotonic continuity or
rollback resistance. New source epochs can be nominated
by an independent current registry. No key rotation protocol is established.
The event cannot extend past the current lower time bound. No claim of
actual late-event uniqueness or authenticated delivery is made.

| Independently established relation | Advisory classification |
| --- | --- |
| Relevant contradiction to the historical closure (CONTRADICTION), or event.upper <= cut.lower | WITHDRAW_RELIANCE |
| CANCELLED and event.lower > cut.upper, without conflicting historical same-source/epoch watermark | AFTER_CUT_CANCEL_NO_REOPEN |
| Uncertain/overlapping order, post-cut other negative, or after-cut cancellation with sequence at/below its same-source/epoch closed watermark | BLOCK_RELIANCE |

Equality to a point cut is pre-cut/at-cut, not after. A contradiction
is a specifically independently established contradiction of the prior
closure, not an arbitrary untrusted label. A structurally invalid,
unavailable or stale nomination raises a fixed redacted `TrustError`;
this is also no permission to rely on the result. No historical result
is changed, no incident is actually latched, no resource is created or
disposed, and no work or grant can be reopened. The classifications
are not complete D5c incident admission. Loss of success-only evidence
or this classifier cannot gate independently authenticated negative
admission or independent outer disposal. Real incident persistence,
withdrawal and quarantine must be separately implemented and reviewed.

## Tests and verification chain

`tests/test_security_cgroup_time_closure.py` uses literal independent
fixture records and a separate canonical hash constructor. It exercises
explicit empty/maximal windows, repeat verification without a token,
exact scope/registry/cut/event binding, time/age/clock sequence and
exclusive deadline boundaries, revocation and key validity, mandatory
source separation, incomplete/repeated/reordered/substituted events,
all seven negative kinds across five interval-order cases, late evidence
after experiment expiry and unrelated revocation, source-epoch changes,
historical registry revision rollback/reuse, a 168-case late registry/cut
clock-order grid (all seven negative kinds, earlier/equal/later clock
sequences, exact endpoints and conflicting/overlapping samples), watermark
contradictions, exact types, every missing slot, foreign objects and bounds. Self-consistent malformed fixture variants
are deliberately re-nominated to test semantic guards beyond equality.
No external service, key, credential, network, process or clock used by
the predicate. The author is not an independent reviewer.

    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -p 'test_security_cgroup_time_closure.py' -v

Require independent exact-candidate review before publishing the branch;
complete exact-head Branch CI before opening a PR; separate exact-preview
PR CI, protected expected-head merge, exact tree readback and separate
Main CI. Record actual test/runtime evidence and unavailable evidence in
Issue #56. Existing workflow, scanner, policy, privilege, store,
D5a-D5f files and downstream pins remain unchanged. No operational
service, real credentials, deployment, release or downstream adoption.
