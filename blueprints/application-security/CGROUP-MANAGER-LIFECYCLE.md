# Cgroup manager authorization and lifecycle contract (9D4)

**Status:** proposed design for independent review. This document refines
[9D3 and its prerequisites](CGROUP-IDENTITY-BOUNDARY.md#9d3--proposed-manager-boundary-and-mapped-identity-prerequisite)
for Issue #56. It is not a manager implementation, an executable protocol,
an environment approval, a new scanner profile, or proof of separated roles.
The existing same-UID fixtures and D1-D3 predicates retain their exact scope.

The first experiment is deliberately limited to two fixed synthetic
processes in a fresh, single-purpose Linux VM. It runs no project source,
package install, repository-controlled configuration, scanner or arbitrary
workload. An independently approved infrastructure image and a separate
environment authorization are prerequisites for any privileged manager
execution. Hosted CI must not be extended to run repository-controlled
code with administrative authority.

## 1. Trust roots and authority separation

| Actor | Owns | Must not own or accept |
| --- | --- | --- |
| Owner / environment authorizer | Explicit approval of the concrete isolated environment, scope, cost, duration and disposal policy | Technical self-certification by a guest or automatic authorization from a green CI result |
| Independent technical reviewer | Exact manager, build, image, bootstrap and supervisor provenance; fixed operation, privilege and evidence contract | A grant to provision resources, an unreviewed mutable reference, or approval of its own implementation |
| External supervisor | One-run grant consumption, exclusive VM identity, hard outer time/resource boundary, cancellation and disposal outside the guest | Commands, arbitrary resource identifiers or extended deadlines supplied by repository/worker or an unauthenticated guest |
| Trusted manager in guest | Fixed lab lifecycle, exact resource/child ownership, independent evidence acquisition, release decision for the fixed probe and bounded cleanup | General execution service, caller-selected command, paths, UID/GID, cgroup target, environment, namespace or policy |
| Dedicated non-root controller | Narrow delegation to the reserved management subtree and a fixed positive-control action | Broad signal authority over worker, manager/ancestor authority, arbitrary external process migration, access to supervisor credentials |
| Dedicated non-root worker | One fixed, bounded denial-probe action in its nominated leaf | Management authority, controller/supervisor channel, writable alternate control mount or inherited administrative handle |

The supervisor and manager are distinct trust functions, even if a future
deployment chooses one infrastructure operator. The supervisor must remain
able to terminate the disposable environment when guest code is hung,
unresponsive or compromised. Neither a worker report nor a manager
self-description establishes the authorization of that manager. The
approved platform, boot chain, supervisor and installed manager are the
trusted computing base of this restricted experiment. A malicious
hypervisor, firmware, kernel or supervisor is outside the proposed
same-guest isolation proof; provenance uncertainty blocks the experiment
rather than being treated as an accepted residual risk.

## 2. One-run authorization envelope

Before allocation, the external supervisor must obtain and independently
verify both the technical acceptance of the exact infrastructure and the
owner's authorization for this concrete experiment. The following is a
logical evidence contract, not a serialization format, a signing scheme,
a key-management implementation or an input schema exposed to a guest:

| Required binding | Evidence authority |
| --- | --- |
| Run identifier, one-use grant, purpose and review version | Supervisor-controlled immutable approval record; exact independent technical review and owner authorization |
| Supervisor executable/service, identity, privileges and disposal interface | Independently reviewed and installed infrastructure outside the disposable guest and checkout |
| Platform, image digest, immutable manager executable/dependency/build identities, bootstrap and both synthetic role executables | Reviewed artifact provenance, verified installation/boot chain and approved immutable launch policy, not guest-provided hashes |
| Approved instance type/scope, resource ceilings, network/credential absence, external deadlines and cost constraints | Owner-authorized supervisor policy; no mutable project or worker settings |
| Fixed role reservation policy, canonical resource layout, exact operation protocol, input/output bounds and cleanup ownership | Independent infrastructure review; actual instance-specific reservations later verified by the manager |
| Run expiry, cancellation and disposal obligations | Independent supervisor clock/state and provider or equivalent trusted environment control; not a guest timer or guest self-report |

The trust anchors, authenticated approval mechanism, exact image/build
process, administrative interface and executable bytes must be selected and
reviewed in a subsequent slice. If they cannot be established, the run is
not authorized. A tag, Git commit alone, image name, UID 0, boot ID,
namespace inode, TLS connection or guest-reported checksum alone is
insufficient. Compare actual loaded/installed executable and dependency
identities against the accepted artifact chain; ensure root-owned,
non-writable-by-role installation outside any checkout, with a fixed
interpreter/runtime if required. A mutable filesystem path is not a pin.

The supervisor consumes a unique grant before any resource allocation and
binds it to the exact instance identity obtained through its own control
plane. Duplicate, expired, changed, ambiguous or reused grants fail closed.
A grant authorizes only this one synthetic experiment and its disposal; it
does not authorize an arbitrary VM, additional account, service, network
connection, privileged command or later scan. An uncertain create result
must be reconciled via supervisor-owned run/resource identity before any
further allocation. No blind retries, reuse of a suspect instance or
automatic renewal. Cancellation can be requested at any time and cannot
be revoked by the guest. Provisioning and actual manager start are separate
gates: verify the approved boot and environment before start, or dispose
without starting the manager.

No credentials for the supervisor/provider, GitHub, repository, target
service or production system enter the guest roles. The manager must not
read a project checkout or accept its environment as configuration.
Administrative interfaces and guest status transport need a separately
reviewed bounded and authenticated design. No remote command endpoint is
proposed here.

## 3. Closed operation and evidence model

The operation names below describe internal fixed transitions, not an
RPC, shell, command-line or privileged helper interface. The supervisor
can authorize one start and cancel its own run, observe bounded status and
dispose the bound resource. It must not proxy arbitrary guest requests.

| Manager operation | Authority and fixed target | Evidence / failure boundary |
| --- | --- | --- |
| Establish | Approved manager instance, genuine boot/namespace view, fixed immutable installation | Mismatch or unavailable source: do not create roles |
| Reserve and prepare | Exclusive preapproved role IDs and manager-owned outer cgroup; one intended delegation and worker leaf | Reject any existing unrelated object, alias, identity collision, unexpected permission or unavailable bound |
| Launch and gate | Exactly two reviewed synthetic direct children; fixed executable, arguments, channels and privileges | Record ownership from creation; no arbitrary process lookup, caller-supplied PID or fallback launch |
| Observe | Bounded genuine kernel evidence for manager and owned live children only | Reject missing, stale, contradictory, overflowed, late or inaccessible evidence; no policy relaxation |
| Provision and place | Only the reserved hierarchy; controller performs the one fixed delegated positive control | Independently read back exact control objects, membership, limit values and intended authority |
| Release one probe | Manager's private worker gate, only after all placement and evidence predicates | One-way, single-use, no arbitrary command; cancellation or uncertainty permanently disables further release |
| Collect | Fixed-size phase/outcome records plus independent state/permission/exit observations | No worker-provided path, identity, authorization, arbitrary log or unbounded output interpreted as evidence |
| Cancel and dispose | Owned handles and resources only; external supervisor remains ultimate disposal owner | No numeric-PID signal fallback, no permission widening, no deletion of unrelated paths, no success from attempted cleanup alone |

No operation may take a filename, environment variable, argv fragment,
executable, mount, signal target, UID/GID, cgroup path or rule from a
repository or worker. Resource identifiers are resolved from the
manager's exclusive reservations and authenticated supervisor run
binding. Fixed sizes, deadlines, ownership and canonical error classes
must be reviewed before implementation; this document assigns no
production values. Any unavailable required kernel feature or policy
prevents release.

### 3.1 Namespace, role and live-evidence binding

For this first lab, require the initial user namespace and common trusted
PID namespace established from the independently approved boot environment.
A known trusted boot-time namespace anchor and genuine mount provenance
must be verified before roles are created and compared to the manager and
both live children, with stable namespace identity across the observation
window. Full identity maps are necessary in the restricted D3 predicate,
not proof of the initial namespace. A future acquisition design must
authenticate the anchor, kernel views and namespace objects independently
of worker data; comparison with guest PID 1 alone is not sufficient.

Reserve two exclusive, distinct non-root UID/GID pairs. UID and GID
are separate domains; D1 four-slot credentials, empty supplementary groups,
zero capabilities, NoNewPrivs and fixed single-threaded readiness process
shape remain mandatory. Check both pairs against manager, other services,
groups, sessions, accounts, unexpected resources and actual overflow IDs.
No existing host account modifications or default overflow values. All six
maps, both actual overflow values and complete status data must be read by
the trusted manager and bound to the same live owned children, policy and
authenticated namespace; D3's offline comparison does not acquire or
authenticate them.

The manager is the genuine direct parent and exclusive wait/reap owner of
both roles. Record each created process and resource before moving to the
next creation, including partial launch and failure outcomes. Retain
independently owned lifecycle handles through release, cancellation and
cleanup. Evidence-context pidfds are not the manager's lifetime handles.
Do not infer ownership of a numeric PID, signal a reused PID, transfer
wait ownership to the controller, or use external sibling services as
substitutes for direct children.

Both fixed children must be created before opening D2b observation
contexts. At each observation window both are at stable trusted gates;
all D2a/b caller premises apply (single owning main thread, default
SIGCHLD, exclusive reaping, no fork/exec, descriptor or signal-policy
changes, concurrent namespace/credential changes or reentrancy).
The existing callbacks provide status/liveness observations only. A
future reviewed acquisition extension must bind bounded genuine map,
overflow, readiness and cgroup evidence to those same owned processes
and namespace anchors before and after the reads, not assume the status
API already does so. Cross-UID read denial, inaccessible namespace links,
incomplete bytes, loss of wait ownership or unstable evidence block the
experiment. No sysctl, mount, dumpability, ACL or credential changes as
a workaround. Observation windows close before any operation violating
their premises; retain lifecycle ownership separately and reacquire fresh
paired evidence at stable gates. An expired or failed observation is
permanently unusable. Deadline checks do not interrupt kernel I/O.

### 3.2 Placement, release and effective authority

The manager-owned outer cgroup boundary for the children is established
before child bootstrap. The manager remains outside the delegated and
worker-controlled hierarchy; the independent supervisor bounds the whole
disposable guest. Both fixed reviewed role executables run with their nominated
restricted identities before role readiness is reported. The worker
remains gated during the controller's single authorized provisioning and
positive-control phase; the controller returns to its stable gate.
A future implementation must independently verify a genuine cgroup v2
mount and exclusive, manager-owned outer hierarchy, intended delegated
subtree, exact parent/leaf identities, required controllers, effective
limit values, actual task membership and no unrelated members. A worker
must be placed in the intended constrained leaf before its fixed probe
runs. Migration of trusted bootstrap code is not containment of its
previous allocations, and says nothing about initial placement before
untrusted work in a later production design.

Positive evidence that the controller can perform the intended narrow
management operation is required before the worker denial probe. Use
only disposable owned test objects and a reviewed reversible fixed
operation; independently confirm the effect and required final state.
The worker must have no authority over the controller, ancestor controls
or supervisor. Review file modes/ownership/ACLs, mount and namespace
views, supplementary groups, descriptors, IPC and credential inheritance.
The manager's own observations are authoritative; child readiness or
completion messages are not proof of identity, permission or membership.

Before release, verify fresh paired D1-D3 evidence and all prerequisite
bounds, placement and readiness. Gates and completion channels are
private, role-specific and bounded; no role may release itself, spoof
another role, send a command to the manager or reuse a previous
phase/run message. Define exact finite message grammar, EOF/error
behavior, maximum bytes, partial-message handling and channel ownership
in the separately reviewed implementation. Deny malformed, repeated,
out-of-order, truncated, oversized or late events. A readiness byte is
not a lasting guarantee. Final observations and release need a reviewed
ordered handoff with stable trusted gates, independently held lifecycle
handles and no authority-changing operation in the interval; uncertainty
or cancellation blocks release. If a race occurs after release, fail
the run and dispose, not declare that release could not have happened.

The single worker release in this lab is for a **fixed synthetic denial
probe only**. It does not presuppose that effective denial has already
been proven. The worker must attempt only the reviewed bounded access
checks against exact disposable resources, with an appropriate controller
positive control and independent existence/identity/readback evidence.
Test denial of modifying limits, creating/removing groups, migration and
other controller/ancestor control interfaces; also verify no privileged
descriptor, alternate writable mount, IPC or supervisor channel. Never
treat absent interface, wrong path, unavailable probe, generic exit code
or incomplete output as proof of denial. Unexpected success, changed
membership/limit/ownership, or a failed positive control immediately
latches failure; stop additional actions and enter disposal. Confirm
unchanged protected state and actual role outcomes. These checks require
real later execution; mocked permission errors and this document do not
prove them.

## 4. Lifecycle and irreversible failure model

The supervisor owns the outer state. The manager's internal evidence
cannot declare the environment disposed. Normal transitions are narrow,
single-use and ordered; unlisted transitions are forbidden.

| Phase | Necessary evidence or action for normal advancement | Normal successor | Failure / loss of evidence |
| --- | --- | --- | --- |
| PLAN | No resource allocated. Independent technical review and owner authorization of the exact one-run envelope are both available. | AUTHORIZED | REJECTED |
| AUTHORIZED | Supervisor consumes the single-use grant before allocation; binds the exclusive disposable instance to the run; verifies approved boot/image, manager installation and initial namespace prerequisites before manager start. | BOOT_VERIFIED | CLEANUP |
| BOOT_VERIFIED | Manager identity, sole lifecycle ownership, role reservations, bounded supervisor policy and exclusive resource identities established; no role executable released. | RESOURCES_BOUND | CLEANUP |
| RESOURCES_BOUND | Both fixed direct children created, dropped to their exclusive identities and held at trusted gates; all D1-D3 evidence and channel/descriptor constraints satisfied. | GATED | CLEANUP |
| GATED | Controller executes only the authorized positive-control/provisioning action; worker stays gated; manager independently verifies leaf, membership, limits and permissions; controller returns to stable gate. | PLACED | CLEANUP |
| PLACED | Fresh final paired observations and readiness/placement evidence match; no cancellation or expired deadline. Permit exactly one fixed worker denial-probe sequence, not a scanner or general workload. | PROBE_RELEASED | CLEANUP |
| PROBE_RELEASED | All bounded positive/negative controls and independent readbacks complete, expected exits observed or failure latched; no further worker action. | CLEANUP | CLEANUP |
| CLEANUP | Release disabled irrevocably; manager attempts bounded disposal of owned processes, channels, cgroup and private ephemeral resources. Supervisor obtains cleanup evidence or takes over on failure/unavailability. | DISPOSAL_PENDING | DISPOSAL_PENDING |
| DISPOSAL_PENDING | Independent supervisor confirms the exact disposable instance and associated resources are destroyed; classify using the latched result and required evidence. | DISPOSED | DISPOSAL_UNCONFIRMED |

REJECTED is terminal only when no allocation has been attempted and
no resource for the run is known or suspected to exist. Otherwise require
independent disposal reconciliation.
DISPOSED and DISPOSAL_UNCONFIRMED are terminal for execution and prohibit
reuse. DISPOSAL_UNCONFIRMED remains a blocking cleanup incident until the
independent supervisor establishes the actual resource disposition; late
confirmation cannot turn a failed or uncertain run into a pass. No
transition goes back to an earlier phase. Failure/cancellation latches
irrevocably, including lost ownership, unexpected exit, failed/late read,
partial creation, unexpected permission, missing cleanup evidence or
uncertain resource disposition. Do not retry a release, restart a child
or re-enter an experiment after failure. The supervisor must be able to
advance directly to independent disposal from any allocated state when
the manager cannot complete cleanup. That path is a failed experiment,
never a shortcut to success.

Set independent finite deadlines for the experiment, cleanup and
supervisor disposal before allocation. The guest uses a monotonic local
deadline for its bounded transitions and observations; the independent
supervisor uses its own clock and hard outer boundary. Do not compare
monotonic epochs across machines, rely on a child timeout or extend the
outer deadline based on guest progress. Local observation checks are
not hard I/O or aggregate runtime bounds. On expiry, loss of contact,
crash or stuck I/O the supervisor must dispose the entire bound VM by an
independently enforced policy. No fallbacks to privileged runner code.

### 4.1 Cancellation and cleanup evidence

Immediately latch failure/cancellation, stop further releases and
close/revoke the manager-owned gate channels as appropriate. Record only
the handles/resources actually acquired. In the future real manager,
dispose exclusively owned child handles with reviewed bounded lifetime
operations, account for every child exit and actual reap, and confirm
no live descendants or unexpected members remain in the owned hierarchy.
Close observation contexts and inherited channels; verify all required
descriptor cleanup. D2b close is neither cancellation nor reaping.
Existing same-UID handoff cleanup is not a cross-UID implementation.
Separately prove the required owned-handle signaling/wait behavior and
any cgroup.kill reliance on disposable synthetic resources; never
substitute numeric PID signals or give the controller broad cross-UID
signal authority.

Verify exact leaf/subtree quiescence, removal, restored/released role
reservations and ephemeral resource cleanup through manager-owned
readback; do not recursively delete an unverified path. Lost ownership,
ambiguous create/remove state, failed reaping, blocked kernel I/O,
permission/identity mismatch or failed cleanup transfers responsibility
to the independent supervisor. No permission widening or retry by
guessing paths/identities. The supervisor destroys the exact VM and all
run-associated ephemeral resources on success and failure alike.
Require independent final provider/environment disposition evidence,
not just a guest's assertion or a submitted delete request. Preserve a
bounded private evidence record before disposal only if safe and
authorized; absence of mandatory evidence prevents success but must not
delay the outer disposal.

### 4.2 Result criteria

| Result | Required meaning |
| --- | --- |
| PASS | Every phase's mandatory evidence present and bound to this run; actual controller positive and worker denial checks succeed; protected state unchanged; normal expected outcomes and reaping/cleanup confirmed; independent instance/resource destruction confirmed; no failure/cancellation ever latched |
| FAILED | Any missing, contradictory, late or failed required observation/action, including unexpected access, cancellation or cleanup escalation; retain reason and independent disposition evidence |
| DISPOSAL_UNCONFIRMED | Resource disposition is unknown, including ambiguous allocation; block any reuse/new experiment under that grant and escalate to supervisor until resolved; never PASS |

No accepted run is possible without verified disposal, even if every
in-guest assertion passed. FAILED is not a claim that exploitation occurred.
A PASS would prove only the accepted fixed synthetic lab scope with exact
image, manager, kernel, policies and evidence at that time. A design
review, green CI, offline mapping pass, same-UID probe or this table cannot
produce that PASS. Scanner activation remains separately gated.

## 5. Evidence and acceptance for subsequent slices

Record only bounded private run evidence: exact reviewed version and
artifact identities, approval reference, run/instance binding,
environment/namespace and lifecycle evidence, phase transitions with
observed outcomes and deadline status, positive/negative control
summaries, exact exit/reap and quiescence evidence, independent disposal
and explicit unknown/failure classes. Raw procfs status/maps, host paths,
private identifiers, tokens and arbitrary child output do not belong in
public logs or this repository. Evidence authenticity, completeness,
ordering and correlation are separate design/implementation gates; a
string named PASS or a JSON field supplied by a guest is not authority.

| Subsequent proof | Minimum acceptance | Current status |
| --- | --- | --- |
| Offline contract validation | Exact bounded inputs and transition table, missing/extra/duplicate/replayed grant fields, wrong artifact/run/role identity, invalid phase, failure/cancellation/expiry and no-pass-on-cleanup-loss cases; all side effects mocked or absent | Design only; no new parser or tests in 9D4 |
| Immutable infrastructure review | Exact reviewed supervisor/manager/bootstrap/role artifacts and build/image/boot trust; closed operations, credentials, capability set, installation and resource policy; separate environment/cost authorization | Not selected or authorized |
| Genuine acquisition and launch | Actual initial namespace, maps/status, separate credential slots, lifecycle/ownership, effective resource and channel boundaries, trusted bootstrap and placement | Not executed |
| Effective denial | Bounded actual positive and negative permission controls, unchanged independent readback, failure handling and cross-UID cancellation/reaping | Not executed |
| Outer disposal and limits | Actual normal and exceptional disposal, independent deadline, cgroup/resource quiescence, then separately reviewed aggregate resource pressure/CPU/disk/output/decoder/provenance checks | Not executed |
| Product integration | Reviewed immutable scanner wiring and supported profile, real fixture and enrollment checks, separately authorized private pilot and all existing local/Branch/PR/Main gates | Not authorized |

For the eventual offline validator, test every transition and explicitly
forbid release from any phase other than PLACED, a second release,
return to an earlier phase, PASS with any latched failure or missing
disposal, accepted reused grant, and authority derived solely from
worker-supplied data. Test failure at every allocation/observation/
release/cleanup edge including lost response, partial creation, late
result and manager disappearance. Simulated failures validate decisions
only, not permissions, kernel deadlines or VM destruction. Do not add a
privileged invocation to existing CI to make a design test green.

9D4 itself is documentation-only. Independent exact-diff review must
check consistency with D1-D3 and the existing [application security
standard](../../standards/application-security.md). The existing central
validation, Branch/PR/Main gates, fixture limits and scanner policy are
unchanged; no new profile, enrollment, downstream pin, release, rule
change, VM provision, account creation, host modification or deployment
follows from accepting this document. The next implementation slice must
select an exact narrow offline evidence/transition contract or a
separately reviewed infrastructure design, without treating this proposal
as authorization to execute it.

## 9D5a. Synthetic envelope and instance-binding equality predicate

This narrow implementation adds `scripts/security_cgroup_envelope.py`
and `tests/test_security_cgroup_envelope.py`. The D4 design above remains
unchanged. These are dormant offline fixtures, not a manager or an
operational authorization protocol. No existing caller, profile,
workflow, protected rule, scanner pin or deployment is changed.

### Closed version 1 grammar

A trusted caller independently nominates an `ExpectedEnvelope` (exact
frozen dataclass type) with an `ArtifactDigests` record and two
`RoleReservation` records. The candidate input is never the source of
these expectations. Expected values are validated before constructing a
canonical byte string. Frozen dataclasses are a programming convention,
not a trust boundary against arbitrary Python execution; the caller
must retain ownership of stable, independently obtained expectations.

The top-level object contains exactly these members:

| Member | Required value |
| --- | --- |
| schema | Integer 1 |
| purpose | String synthetic-two-role-denial |
| kind | String envelope (before allocation) or instance-binding (separate later evidence) |
| run_id, grant_id, review_id, owner_approval_id | Four distinct, nonzero 32-character lowercase hexadecimal synthetic reference strings |
| artifacts | Object containing exactly supervisor, image, manager, bootstrap, controller, worker, boot_policy, run_policy, each a nonzero 64-character lowercase hexadecimal nominated digest |
| roles | Object containing exactly controller and worker, each an object containing exactly uid and gid |
| instance_id | Present only for kind instance-binding; nonzero 32-character lowercase hexadecimal synthetic reference |

Each role UID and GID is an integer in the inclusive range 1 through
4294967294, excluding root and the all-ones value. Booleans are not
integers for this contract. The two UIDs must differ, as must the two
GIDs; the UID and GID domains remain separate. This does not allocate
identities or establish availability, live credentials, initial namespace
membership, overflow-ID exclusion or collision avoidance against the
manager and other processes. D1-D3 and the later actual environment
proofs remain mandatory. Artifact digests identify nominated artifacts
or reviewed bundles/policies; they do not prove their existence,
provenance, loaded content, dependencies, boot state or authenticity.

### Exact representation and predicate

Both candidate records must have exact type bytes, be nonempty and
contain at most 4096 bytes each. The sole accepted representation is
ASCII JSON with keys sorted lexicographically at every object level,
double-quoted keys and strings, compact comma/colon separators without
spaces, decimal integers in their normal unsigned representation, no
BOM, whitespace, newline, trailing data, duplicate keys, alternate
escaping or alternative numeric representation. There are no arrays,
optional members, floats or nulls in the grammar. The ASCII JSON object
is also valid UTF-8. This conservative format intentionally does not
accept other semantically equivalent JSON representations.

The module builds the unique expected representation using standard
library json.dumps with sort_keys=True, separators=(",", ":"),
ensure_ascii=True and allow_nan=False. It serializes only bounded,
validated expectation values, checks the resulting size and compares
the candidate bytes exactly. It does not decode, parse, normalize or
reserialize the candidate. Missing, extra or duplicated members,
incorrect types, invalid values, unknown schema/purpose/kind,
cross-role or cross-run substitutions, and all noncanonical forms
therefore fail closed without a general-purpose candidate JSON parser.

`verify_envelope(raw, *, expected)` checks the pre-allocation record
only. No instance identity may appear in that record.
`verify_evidence_binding(envelope, binding, *, expected,
expected_instance_id)` requires both canonical records to match the
same independent expectation and the later binding record to contain
the independently nominated instance reference. In a future real
implementation that reference must come from the trusted supervisor's
control-plane evidence, never from the guest. The current module
does not acquire or authenticate it.

Both functions return None on equality or raise EnvelopeError with
one of three fixed diagnostics (invalid synthetic expectation,
invalid record size/type, record differs); no submitted values are
emitted. These are nonsecret synthetic identities, not authentication
credentials. The module has no file/network operations, clock, process
launch, actual grant issuer, grant consumption, persistent state,
resource allocation, privileged interface or lifecycle authority.

**Equality is not authorization.** Repeating the same matching records
intentionally produces the same result. Distinct reference strings do
not prove independent approval actors or fresh grants; matching digests
do not establish provenance. Real authenticated approval, durable atomic
one-use consumption across restarts, expiry, cancellation and replay
prevention, independently established instance identity, ordered phase
transitions, sticky failure and independent disposal are separate gates.
No release decision, lifecycle PASS or operational acceptance may be
derived from this predicate alone.

### Verification boundary

The synthetic fixtures exercise the canonical positive case, every
member's absence or incorrect type, extra and duplicate members at
every object level, changed scalar bindings, invalid expectation types,
reference and role collisions, digest/ID grammar, same-domain role
uniqueness, exact size/type limits, noncanonical and trailing bytes,
instance/kind boundaries and redacted errors. They explicitly reject
matching malformed expectations and demonstrate stateless repeatability.
The existing security unittest discovery automatically includes these
tests. No real grant, VM, worker, manager, kernel permission or disposal
is tested by these fixtures; the complete existing Branch/PR/Main
verification gates and independent review remain required.


## 9D5b. Synthetic lifecycle transcript and sticky-failure classifier

This narrow, dormant implementation adds
`scripts/security_cgroup_lifecycle.py` and
`tests/test_security_cgroup_lifecycle.py`. All preceding D4/D5a bytes
and existing code, fixtures, CI, policy, scanner pins and runtime
callers remain unchanged. This is an offline finite model, not an
operational state machine, supervisor, grant ledger or privileged
manager. It does not execute or authorize any transition.

### Closed synthetic input and output contract

`classify_transcript(events, *, expected_run_id, expected_grant_id)`
accepts an exact tuple of one through nine exact frozen, slotted
`Event` dataclass instances (Python 3.10+ for slotted dataclasses).
All seven fields must exist. There is no candidate JSON decoder,
dictionary conversion, iterable coercion, implicit default, caller
supplied prior state or claimed result. Every event has:

| Field | Exact permitted value |
| --- | --- |
| schema | Integer 1, not bool |
| run_id, grant_id | Independently nominated, distinct, nonzero 32-character lowercase hexadecimal strings; both must match on every event |
| phase, successor | One of the nine D4 nonterminal phases or three D4 terminal states; the source must equal the internally derived current nonterminal phase |
| outcome | NORMAL, FAILURE, CANCELLED, EXPIRED, TAKEOVER, RELEASE_UNCERTAIN |
| allocation | NONE, SUSPECTED, KNOWN |

All string fields require exact str (not subclasses), references have
exact length and grammar, and the closed labels are bounded to 32
characters before membership tests. No arbitrary foreign-object
equality, hashing or iteration is required. The caller must own
stable synthetic facts and independently supply the two expected
references. Frozen dataclasses and module constants are programming
conventions, not a sandbox against arbitrary Python execution.

D5a envelope/instance equality, the artifact/role/instance bindings,
actual evidence acquisition and provenance remain separate mandatory
gates. D5b compares only the two run/grant reference slots; it does
not accept or validate D5a records, issue/consume a grant, prove fresh
observations, authenticate the event source or establish actual
instance identity. A matching synthetic transcript is repeatable;
omitting a real-world event from an otherwise matching transcript
is not something this classifier can detect. Real authenticated,
complete, ordered event acquisition and durable one-use authority
must be implemented separately.

### Labelled transition relation

Begin at PLAN with allocation NONE and failure/release/cleanup flags
false, reconstructed from scratch for each classification.
The nine normal successors are exactly the D4 section 4 table.
NORMAL is a synthetic assertion that the corresponding phase's
mandatory evidence and action were satisfied; it is not that
evidence. The normal PLAN edge requires NONE; the normal AUTHORIZED
edge requires KNOWN (the normal boot verification prerequisites are
assumed for this fixture). All later normal execution phases thus
have KNOWN allocation history.

Allocation is cumulative knowledge, not the current existence or
count of resources. NONE means no allocation attempted or known or
suspected; SUSPECTED includes ambiguous attempts or lost create
responses; KNOWN means at least one resource was identified (which
may be partial). It can only stay the same or advance in the order
NONE, SUSPECTED, KNOWN. Independent confirmation of final
disposition does not erase the history of allocation. A normal
disposal edge may follow failed allocation even if the supervisor's
synthetic reconciliation established that there was nothing to
destroy.

FAILURE, CANCELLED and EXPIRED each latch failure and take the D4
failure edge, subject to the following conservative refinements.
TAKEOVER latches failure and jumps directly to DISPOSAL_PENDING from
AUTHORIZED, BOOT_VERIFIED, RESOURCES_BOUND, GATED, PLACED,
PROBE_RELEASED or CLEANUP, provided allocation is at least SUSPECTED.
RELEASE_UNCERTAIN is permitted only from PLACED to CLEANUP and
also latches failure. It does not assert that a real release was
prevented or that it occurred. A failed cleanup uses a failure
label rather than a normal cleanup edge, even though the successor
is the same. Missing disposal evidence is never a normal edge.

Two refinements preserve the D4 prose boundaries in cases not
distinguished in the original 55-path abstraction:

- In PLAN, a generic failure/cancellation/expiry leads to REJECTED
  only with allocation NONE. With SUSPECTED or KNOWN it instead
  leads directly to DISPOSAL_PENDING, just as a takeover in PLAN
  with possible allocation does. A normal PLAN edge with suspected
  or known allocation is invalid. No authorization can be derived
  from an unexpected allocation.
- In DISPOSAL_PENDING, a failure/cancellation/expiry may terminate
  at DISPOSAL_UNCONFIRMED (no independent confirmation), or at
  DISPOSED (synthetic independent disposition confirmation with
  failure already latched by that event). This explicitly models
  the failure of a run during disposal even when disposal itself
  is confirmed. It never turns the run into success.

The classifier checks every ordered source/target pair, enforces
the sticky failure flag, permits the single normal PROBE_RELEASED
edge only from PLACED without failure or prior release, and records
normal CLEANUP completion. After any non-NORMAL label, only cleanup
and disposal progression can occur. No edge may go backwards,
skip normal prerequisites for a success path, retry a release, or
follow a terminal state. In particular late confirmation after an
unconfirmed terminal disposition cannot change that transcript;
actual external incident reconciliation remains necessary and is
outside this model.

The complete transcript must reach exactly one terminal state.
Only the following derived fixed strings can be returned:

| Synthetic classification | Condition |
| --- | --- |
| SYNTHETIC_PASS_PATH | DISPOSED after the single complete normal sequence, including normal release, normal cleanup and KNOWN allocation history; no failure ever latched |
| SYNTHETIC_FAILED_DISPOSED | DISPOSED with a latched failure, including takeover or late failure during disposal |
| SYNTHETIC_DISPOSAL_UNCONFIRMED | DISPOSAL_UNCONFIRMED with failure latched |
| SYNTHETIC_REJECTED | REJECTED on the pre-allocation failure edge only |

The first result is a passing path of the abstract model, not a
real lifecycle PASS, release permission, or proof of disposal.
Malformed, excessive, wrongly bound, incomplete or disallowed
transcripts raise LifecycleError using only fixed diagnostics:
Invalid synthetic lifecycle expectation, Invalid synthetic lifecycle
transcript, or Incomplete synthetic lifecycle transcript. No raw
values are interpolated. No result or actual resource disposition
is inferred from an exception. All state is local to the function;
a failure cannot be cleared within one transcript, but persistent
failure latching across rewritten transcripts, sessions or restarts
is deliberately not implemented. Terminal states forbid additional
events within that transcript, not subsequent calls to this pure
classifier.

### Focused offline verification and remaining boundary

Tests use a separate literal D4 table and a separate labelled edge
relation. The 55 original terminal paths are individually classified
(1 passing path, 26 failed-disposed, 27 unconfirmed, 1 rejected).
The refined relation including allocation history, distinct failure
labels and both conservative refinements has 1,725 complete terminal
paths, all executed in the fixture (1 passing path, 983 failed-disposed,
738 unconfirmed, 3 rejected). These counts describe the finite
synthetic grammar, not real system outcomes or a probability model.
For 15 reachable nonterminal combinations of phase, allocation and
failure latch, the matrix exercises all 12 target states, six labels
and three allocation values: 3,240 combinations, 133 allowed
and 3,107 rejected. Invalid edges must fail as invalid, not merely
as incomplete transcripts. Allowed edges are completed with a
reference suffix; all refined complete paths are also tested.
Additional fixtures cover wrong sources and ordering, partial
allocation and knowledge downgrade, cancellation/expiry, uncertain
release, takeover, cleanup failure, late/terminal events, reference
mismatches, malformed/missing fields, exact types and size bounds,
fixed diagnostics and stateless repeatability.

The existing security unittest discovery automatically includes
these tests. No clock, persistent ledger, real cancellation race,
external process, file/network read, privileged interface, VM,
role credential change, release or disposition operation is in
this module. Real authenticated and immutable evidence/approval
binding (including D5a), durable atomic grant consumption and failure
recording, actual deadline enforcement, crash/restart and ordered
handoff/cancellation races remain distinct separately reviewed
gates. Independent disposal and actual separated-role enforcement
must still be proven on an explicitly authorized disposable
environment. Scanner integration and downstream adoption remain
separate. No operational authority follows from this classifier.


## 9D5c. Durable authorization and evidence-state contract

The separate [durable authority contract](CGROUP-DURABLE-AUTHORITY.md)
refines the supervisor-owned persistence, one-use grant, evidence
admission, external-effect and final-result boundaries of D4-D5b.
It is design-only, not an implemented ledger or authority to execute.
No existing predicate, phase relation, workflow, scanner, role or
environment is changed by this addition.
