# Synthetic two-signature approval lab (9D5e)

**Status:** implementation candidate; review and acceptance are recorded
in Issue #56 against exact Git objects and actual test evidence.

This narrow continuation of [D5c](CGROUP-DURABLE-AUTHORITY.md) and
[D5d](CGROUP-PERSISTENCE-LAB.md) tests cryptographic verification of two
independently nominated, one-run decisions. It does not authenticate
real people, integrate the D5d store, or grant permission to execute.
The [D1-D4 boundaries](CGROUP-MANAGER-LIFECYCLE.md) remain mandatory.
No existing implementation, policy, workflow or downstream pin changes.

## Fixed local candidate and trust assumptions

The candidate is pure Ed25519 as specified by [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032),
using the existing local OpenSSL 3.x executable and its default provider.
Public keys use the canonical 44-byte Ed25519 SubjectPublicKeyInfo DER
encoding (the 12-byte prefix `302a300506032b6570032100` followed by 32
key bytes), consistent with [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410).
Signatures are exactly 64 bytes. There is no custom signature algorithm,
algorithm negotiation, certificate processing or untrusted key lookup.
The actual executable and library version used in each test are evidence,
not a production provenance or supply-chain decision.

The fixture supervisor nominates a frozen `ApprovalContext` independently
of the submitted bytes: authority and epoch, exactly one OWNER and one
REVIEWER, their actor identifiers, pinned public keys, key validity
intervals, revocation facts, shared decision interval and current synthetic
integer tick. The two actor identifiers AND public keys must differ. Keys
are independently generated for the fixture; this is not an enrollment
or public-key validity/possession protocol. A record cannot select its own
trusted key, actor, role, time, decision, policy or authority epoch.

The expected D5a envelope is separately nominated and verified with
`verify_envelope`. Its exact artifact digests, role reservations and
run/grant/decision identities are retained; neither submitted decision
can substitute a different envelope. The first lab deliberately binds
both decisions to a single run/grant; reusable technical review under
D5c is not implemented. The digest of the run policy binds bytes only;
this lab does not establish that actual policy, resource, cost, network,
installation or boot predicates are true.

Ticks are exact integers from 0 through 2^32-1, not timestamps read from
the operating system. Require `not_before <= now < expires` and the
entire decision interval to be within both independently nominated key
validity intervals. Revoked keys block the pair. No grace period, clock
fallback, implicit conversion, reissue or time-extension operation.
A real trusted clock, fresh revocation registry, authenticated actor/key
registration, role separation and serialized revalidation at effect
boundaries still require their own review and evidence. A caller that
controls the trusted nominations can fabricate authority; this is a
fixture boundary, not a protection against that caller.

## Closed signed record grammar

Each exact decision is compact sorted ASCII JSON (no trailing newline),
with exactly the following members. All IDs are nonzero lowercase hex
strings of length 32, all hashes length 64. `schema` is the integer 1.
`kind` is `synthetic-approval`; `decision` is `APPROVE`.

| Members | Independent expectation |
| --- | --- |
| `role`, `actor`, `key_sha256` | OWNER or REVIEWER, the nominated actor, SHA-256 of exact pinned DER key |
| `authority`, `epoch` | Exact nominated authority and epoch |
| `run_id`, `grant_id` | Original expected D5a run and grant |
| `decision_id` | D5a owner_approval_id for OWNER, review_id for REVIEWER |
| `envelope_sha256` | SHA-256 of ASCII `d5d-envelope-v1`, a zero byte, then exact D5a envelope |
| `run_policy` | Original expected D5a run-policy digest |
| `not_before`, `expires` | Exact shared nominated decision interval |

Sign the ASCII domain `repository-governance:d5e:approval:v1`, a zero
byte, then the exact canonical decision bytes. No external prehash or
fallback domain. The full expected record is constructed from validated
independent values, and the submitted bytes must be identical. No parsing,
normalization or acceptance of duplicate/extra/missing JSON members.
The envelope and both submitted records must each be exact `bytes` of
1..4096 bytes; detached signatures are exact `bytes` of length 64.
These are synthetic bounds, not operational capacity or lifetime policy.

## Verification boundary

`security_cgroup_approval.verify_approval_pair` verifies the context,
input bounds, D5a equality and exact canonical decisions before invoking
the verifier. For each of the two signatures it uses the fixed executable
`/usr/bin/openssl`, `pkeyutl -verify -rawin`, the default provider and DER
public key format. The three input files have fixed names in a private
fresh local temporary directory, removed after verification; there is no
private key in the verifier. See the [OpenSSL pkeyutl documentation](https://docs.openssl.org/3.0/man1/openssl-pkeyutl/)
for the one-shot Ed25519 interface. The operation has a five-second timeout
per subprocess, no shell, a restricted explicit environment and no
inherited stdin or output. No submitted path, command, argument, config,
plugin or provider name is interpreted. Local filesystem and executable
integrity are trusted fixture assumptions. Missing verifier, process error,
failed signature or malformed input raises a fixed redacted error; no
signature bytes, subprocess output, key or path enters diagnostics.

Success returns `None`, not an authorization token, Evidence object,
receipt, or state mutation. Exact repeat verification can succeed; only
the existing D5d ledger owns consumption, reservations and historical
receipts. There is intentionally no adapter that turns a valid signature
into `Evidence(authenticated=True)`. In particular, failure/cleanup and
incident admission must not require currently eligible positive approvals;
D5c requires independently authenticated negative evidence even after
expiry. This lab verifies only the positive one-run approval pair, not
operation-specific evidence, source ordering, cancellation, closure,
continuity or a recovery decision.

## Focused acceptance and remaining gates

Tests independently construct literal envelope/decision bytes and create
three ephemeral Ed25519 key pairs locally with OpenSSL. They exercise
actual positive and negative signatures, signed wrong fields for both
roles, wrong-domain and cross-key signatures, noncanonical signed records,
wrong independent envelope/artifact/role expectations, duplicate actors
and keys, replaced keys, time/expiry/revocation bounds, input sizes and
types, and injected missing-verifier/timeout errors. Ephemeral fixture
keys and signature inputs are never committed or printed. Missing OpenSSL
is a test failure, not a skip. The existing security test discovery includes
`test_security_cgroup_approval.py`; no new privileged job or runtime
service is introduced.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover \
  -s tests -p 'test_security_cgroup_approval.py' -v
```

Record the actual environment, exact hashes, focused and complete test
results and any unavailable evidence in Issue #56. Independent review of
the exact implementation and test bytes must precede a verification branch.
The existing Branch CI, separate PR CI, protected merge, exact tree readback
and separate Main CI are mandatory. Do not waive missing tests.

Later gates must establish real actor/key ownership and trust-store
provenance, revocation and trusted time ordering, authenticated independent
operation/evidence sources, serialized D5d integration and external
continuity/fencing. Real provider/instance reconciliation, independent
outer disposal, separated runtime roles and enforcement remain separate.
No operational grant, key, credential, service, server, provider, cost,
scanner activation, profile change, downstream repin, release or deployment
is selected or authorized by this lab.
