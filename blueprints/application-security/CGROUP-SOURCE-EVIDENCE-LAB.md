# Synthetic signed source evidence lab (9D5f)

**Status:** implementation candidate; review and acceptance are recorded
in Issue #56 against exact Git objects and actual test evidence.

This continuation of [D5c](CGROUP-DURABLE-AUTHORITY.md),
[D5d](CGROUP-PERSISTENCE-LAB.md) and [D5e](CGROUP-APPROVAL-LAB.md)
verifies one independently nominated signed observation. It is not a
ledger admission predicate, an authenticated live observation mechanism,
or permission to execute, release, finalize or dispose of resources.
All [D1-D4 boundaries](CGROUP-MANAGER-LIFECYCLE.md) remain mandatory.
No existing code, workflow, policy or downstream pin is modified.

## Independent nominations and closed scope

The fixture supervisor independently nominates the exact D5a expected
envelope, an ExpectedEvent and a SourceKey. The caller must not derive
these expectations from submitted records, requests or observations.
ExpectedEvent contains the authority and authority epoch, owner and
reviewer actor and pinned-key fingerprints, expected source identity,
source epoch and sequence, evidence and request identities, previous
head version and digest, instance reference, operation, operation detail,
allocation label, observation tick and observation digest. SourceKey
pins a source identity/epoch, actor, one role, DER key, validity interval
and revocation status. Their source identity and epoch must agree.
The three actor identifiers and three key fingerprints must differ.
Owner and reviewer fingerprints are historical identity nominations;
there is no positive approval signature, eligibility window or decision
renewal in this API. This cannot prove real actor ownership, key
provenance, global cross-source separation or enrollment. The fixture
uses separately generated valid canonical pinned keys; arbitrary public
key enrollment and equivalent or invalid curve-point handling are not
provided. The caller and local module/executable/filesystem integrity
remain trusted fixture assumptions.

Only the following observation groups are supported. Each entry binds
exactly the displayed D5d request data and the exact sorted fact group;
no submitted value chooses the source role or adds other facts.

| Nominated source role | Operation / data | Exact facts |
| --- | --- | --- |
| RUNTIME_OBSERVER | ADVANCE / successor RESOURCES_BOUND | RESOURCES |
| RUNTIME_OBSERVER | ADVANCE / successor GATED | GATES, IDENTITIES |
| RUNTIME_OBSERVER | ADVANCE / successor PLACED | PLACEMENT, READINESS |
| RUNTIME_OBSERVER | ADVANCE / successor CLEANUP | PROBE_COMPLETE |
| RUNTIME_OBSERVER | CLEANUP / kind NORMAL | NORMAL_CLEANUP, REAP |
| SAFETY_OBSERVER | LATCH / reason FAILURE, CANCELLED, EXPIRED, TAKEOVER, RELEASE_UNCERTAIN, RESTART or CONTRADICTION; allocation NONE, SUSPECTED or KNOWN | Exact reason only |
| SAFETY_OBSERVER | INCIDENT / kind CONTRADICTION | CONTRADICTION |
| DISPOSITION_OBSERVER | CLEANUP / kind NO_ATTEMPT | NO_ALLOCATION |
| DISPOSITION_OBSERVER | CLEANUP or INCIDENT / kind DISPOSITION | DISPOSITION, NO_RESOURCES |

ADVANCE and NORMAL cleanup require a nonempty independently nominated
instance reference. NO_ATTEMPT and NONE allocation require an empty
instance reference. Other negative/disposition observations can bind
an existing instance or an empty reference for an unbound/ambiguous
allocation. The latter is not evidence that no resource exists.
Allocation is an empty nomination outside LATCH. Source capabilities
are intentionally limited to these 16 operation/detail groups and the
specified allocation labels; no ADMIT, CONSUME, BIND, allocation/release
intent, OBSERVE_RELEASE, closure or FINALIZE. CURRENT_AUTHORITY,
ELIGIBLE, APPROVALS and SOURCE_CLOSED are not produced. In particular,
a signed fact group is not complete D5d Evidence. The actual current
phase, allowed edge, prior failures, source sequence progression,
immutable instance/provider binding, authoritative head, reservation,
intent, source closure, and outcome guards remain separate.

## Byte grammar and cryptographic binding

The verifier uses the unchanged D5a equality predicate. All five
submitted values are exact bytes: envelope, request, opaque observation
and signed record each 1..4096 bytes; detached signature exactly 64
bytes. The request must be the exact sorted compact ASCII JSON with
schema 1 and D5d members request_id, run_id, grant_id, operation, version,
previous, source_id, source_epoch, source_sequence, evidence_id and data.
The expected request is constructed from independent nominations and
the closed scope, not parsed from a submitted request. Run/grant and
all artifact/role/decision identities are covered by D5a. All reference
strings are nonzero lowercase hex length 32, digests nonzero lowercase
hex length 64. Empty instance is allowed only as described above.
Version and source sequence are exact integers 1..2^32-1, previous is
nonzero (only post-admission request bindings are in scope). This is an
identity check, not a check that a version is current or a sequence is
next; exact repeat verification may succeed, including for a historic
negative observation. Stale cancellation resolution against a current
serialized head remains a separate integration gate.

The exact signed record is the complete expected request plus the
following members. Compact sorted ASCII JSON, no trailing newline;
all types, member names and values are fixed by the independent
nomination. There is no submitted JSON parsing or normalization.

| Additional members | Expected value |
| --- | --- |
| kind | synthetic-source-evidence |
| authority, authority_epoch | Independent authority nomination |
| owner_actor, reviewer_actor, owner_key_sha256, reviewer_key_sha256 | Independent historical identities and SHA-256 of exact pinned DER keys |
| source_actor, source_role, source_key_sha256 | Nominated source actor, role and SHA-256 of exact pinned DER key |
| envelope_sha256 | SHA-256 of ASCII d5d-envelope-v1, NUL, exact envelope |
| request_sha256 | SHA-256 of ASCII d5f-request-v1, NUL, exact request |
| instance_id, facts | Exact independent instance and scope-derived sorted fact list |
| observed_tick, observation_sha256 | Independent tick and SHA-256 of ASCII d5f-observation-v1, NUL, exact opaque observation |

The observation digest must also independently match the supplied
bounded observation bytes. Neither a digest nor a signature proves
that the opaque bytes truthfully establish the claimed facts. Actual
observation acquisition, content interpretation, provenance, source
closure and independently acquired truth remain separate requirements.
Sign the ASCII domain repository-governance:d5f:evidence:v1, NUL, then
the exact record bytes using pure Ed25519 (RFC 8032 / RFC 8410). The
D5e approval domain is not accepted. The key is exactly 44-byte SPKI
DER with prefix 302a300506032b6570032100 followed by 32 nonzero key
bytes. Here nonzero means not all zero; DER shape is not key validation.

## Verification and failure boundaries

All ticks are exact uint32 integers. The source must be nonrevoked and
valid_from <= observed_tick <= now < valid_until. These are independently
nominated synthetic ticks, not trusted real time. There is no check of
positive approval eligibility, no maximum observation age or real-time
ordering/closure proof, no key rotation/revocation freshness mechanism.
An expired or revoked source must not be used; independently
reacquiring trustworthy negative evidence or enforcing outer disposal
must remain possible outside this verifier. A verification failure
cannot authorize continued work, clear failure or block independent
outer disposal. No time fallback, implicit coercion or renewal.

The verifier checks exact dataclass types and complete required slots
before dereference, bounds and scalar types before equality/hashing,
closed role/data/fact scope, D5a equality, request equality, observation
digest and record equality before signature verification. It calls
only /usr/bin/openssl pkeyutl -verify -rawin with default provider and
DER format, fixed filenames, explicit restricted environment, private
fresh local temporary directory, discarded subprocess streams and
five-second timeout. There is no private key, shell, command/path
selection or provider negotiation in the verifier. Missing executable,
process/IO error, malformed input or nonmatching signature raises a
fixed redacted EvidenceError. No submitted bytes, key, path or process
output enters its diagnostic. Success returns None, never a D5d
Evidence(authenticated=True), receipt, truth decision or authorization.
The verifier does not mutate any ledger, source counter, resource or
external system. Source time, identity, truth and head/sequence
revalidation must occur at separately reviewed serialized admission;
no valid signature alone can substitute for those conditions.

## Verification and remaining gates

The existing security discovery includes test_security_cgroup_source_evidence.py.
The fixture generates five ephemeral Ed25519 key pairs, reports actual
Python and fixed OpenSSL executable/library runtime, constructs literal
independent records and uses real signatures. Tests cover all 16
operation/detail groups, unbound negative and disposition observations,
repeat verification, signed changes to every record member and every
request member, cross-role/domain/key substitution, altered observation,
D5a mismatch, slot completeness, foreign types, counter and input bounds,
time/revocation, process failure/timeout and real subprocess isolation
and cleanup. The implementation and fixture author is not an independent
reviewer. No fixture key or signature artifact is committed or printed.
A missing runtime or failing test is not a skip.

    PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -p 'test_security_cgroup_source_evidence.py' -v

Record exact Git identities, actual local tests/runtime and unavailable
evidence in Issue #56. Independent exact-candidate review before Branch
CI, then separate PR CI, protected expected-head merge, exact tree
readback and separate Main CI. Require actual runtime readback in all
three CI gates, not inferred runner versions. No existing protection,
privileged workflow or scanner is changed. Real actor and key registry,
source authenticity and acquisition, time/revocation/source closure,
serialized D5d integration, external continuity/fencing, real effect
and provider/instance reconciliation, independent disposal and
separated runtime roles remain distinct gates. No operational credential,
service, provider, server, cost, release, deployment or downstream
adoption is selected or authorized by this lab.
