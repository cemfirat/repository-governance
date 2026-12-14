# Cgroup worker identity boundary — staged design contract

This is a proposed, dormant implementation boundary for the central synthetic
probe in Issue #56. It is not a new scanner profile, a deployed sandbox, or an
approval to change host identities or run arbitrary workloads. Existing
same-UID migration and scanner behavior remain unchanged. Actual evidence and
approval belong in the issue and the exact-SHA CI logs.

## Threat model and role separation

The present fixed child runs under the same UID as the controller and is
trusted. A successful migration does not prevent that child from modifying
controller-owned control files or affecting the controller. Cgroup membership
alone is not an authorization boundary.

For a subsequent independently reviewed synthetic probe, require three
separate roles:

- A trusted manager, outside the workload boundary, prepares and disposes
  only a fixed dedicated disposable environment. No privileged execution of
  repository- or target-controlled Python, shell, binaries or configuration.
  The exact manager, fixed administrative operations, immutable source
  provenance, ownership, permissions and cleanup protocol require separate
  review before they are introduced.
- A dedicated non-root controller identity owns the delegated management
  subtree. It must not be the general runner user, share the worker's UID or
  GID, inherit privileged supplementary groups, receive secrets or retain
  capabilities.
- A dedicated non-root worker identity has no authority over the controller
  or any cgroup control interface. It must not share the controller's UID,
  GID or supplementary groups, reuse an unrelated service account, inherit
  a privileged descriptor, socket, credential or writable controller path.
  Neither role may be able to acquire the other's identity.

The manager must allocate and verify identities independently of target
inputs, with exclusive ownership and lifecycle. No persistent user,
permission, sudoers or system service changes on shared or production
hosts. Fixed identities and their creation/disposal mechanism have not yet
been selected. The existing runner account is not proof of this contract.

## 9D1 — offline identity evidence

The new checker accepts two bounded byte snapshots with the exact expected
PID, UID and GID for each role from a trusted caller. Require distinct
positive PIDs, non-root UIDs and non-root GIDs, all four real/effective/
saved/filesystem credential slots equal to the nominated identity, no
supplementary groups, all five capability sets zero, NoNewPrivs=1,
single-threaded fixed probe and TracerPid=0. Require Pid and Tgid to match
the expected process leader; missing, duplicated, malformed or contradictory
required evidence fails closed. Unrelated well-formed status fields are
not interpreted. Reject oversized evidence; emit only fixed diagnostics.

This pure comparison does not read procfs, change credentials, migrate,
launch, signal or authorize work. The single-thread restriction is for
the future fixed readiness probe only, not a scanner execution model.
The parser cannot establish source authenticity, liveness, namespace
identity, effective ACLs, resource containment or absence of inherited
descriptors. NoNewPrivs limits privilege gain on exec, not every route to
privilege. The caller must independently verify a common trusted
PID/user namespace and owned live process identity throughout the handoff,
including PID reuse protection, genuine bounded kernel reads, exact
membership and cleanup. Never accept worker-supplied status as evidence.

## 9D2a — owned live direct-child evidence acquisition

Add a dormant read-only Linux helper for a trusted caller's already-created,
fixed synthetic direct child. It must not be used as a general PID inspection
or launch interface. The caller must exclusively own the child's wait/reap
lifecycle, have default SIGCHLD without native auto-reap, control and verify
the genuine procfs mount and common namespaces, and keep the child at a
stable trusted readiness gate without concurrent identity, signal-policy,
mount or namespace changes. Do not nominate a PID from worker/target input.

Open a pidfd for the nominated PID. Require a live, waitable child via
non-reaping waitid(P_PIDFD, WEXITED | WNOHANG | WNOWAIT) and zero poll
events before and after the read. A stopped child can still satisfy
liveness. Open fixed /proc with directory/no-follow/close-on-exec flags,
require its self link to match the caller PID, anchor parent and child
directories relative to that descriptor, compare device IDs, and compare
PID and user namespace device/inode pairs before and after the read.
Read the fixed regular status file on the same device to EOF, including
an overflow check at 65,536 bytes; require the D1 field grammar, exact
Pid/Tgid and unique exact PPid matching the caller. Close all owned
descriptors on success or failure; never reap or signal in the helper.
Missing or mismatched evidence fails closed with fixed diagnostics, no
fallback. Raw status remains internal, never emitted to logs or artifacts.

The live interval and exclusive wait ownership, together with the trusted
procfs PID view, bind the numeric proc directory to the nominated child
during the observed read. The helper is not a trusted-mount verifier,
a namespace allocator, an atomic identity/readiness proof, a lifetime
pidfd lease, or a wall-time bound. Nonblocking flags do not guarantee
a deadline for kernel I/O. It closes the pidfd before returning and
cannot guarantee liveness or credential stability afterward. D1 role
credential predicates still require separate evaluation. The future
manager must retain process lifecycle ownership through release and
cleanup, independently check mapped identities, including unmapped or
overflow IDs, and verify stable readiness, exact membership, actual
permissions and no inherited authority. No privileges or procfs mount
policy are changed if evidence is unavailable across UIDs.

Local tests use only fixed same-UID children of the test process and
synthetic negative fixtures; no privileged manager or cross-UID
credential change, no target execution, no cgroup IO. Actual namespace
equality and genuine procfs reads for same-UID children are tested;
namespace-mismatch and other injected failure cases are not evidence of
real cross-namespace or cross-UID denial. Existing CI discovers the new
test methods without any workflow change. Actual role/manager lifecycle,
cross-UID snapshot access, distinct credential proof and worker denial
remain separate gates.

References: [pidfd_open(2)](https://man7.org/linux/man-pages/man2/pidfd_open.2.html),
[waitid(2)](https://man7.org/linux/man-pages/man2/waitid.2.html) and
[proc_pid_status(5)](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html).

## 9D2b — scoped live direct-child observation context

Extend the dormant D2a helper with an explicit context-managed observation
window. The trusted owner nominates its already-created fixed synthetic
direct child and a positive integer absolute monotonic_ns deadline. All
D2a premises apply for the entire context. Do not fork, exec, manipulate
descriptors, use the context reentrantly, change credentials, namespaces,
mounts or signal policy, or introduce other threads or competing reapers.
This is not a general process inspection interface.

Acquire one private close-on-exec pidfd and check live, waitable child
status without consuming it before yielding the two callbacks, snapshot
and assert_live. Neither callback exports a descriptor or accepts a
replacement PID or path. The context retains that same pidfd across all
observations; every snapshot uses the D2a bounded complete anchored
procfs read and namespace/parent checks, with liveness checked before and
after the read, including after closing its temporary procfs descriptors.
The existing one-shot D2a API uses the same extracted read path and
still closes its own pidfd before returning. It has not been given a
deadline or a new caller.

Check the owning process, Python main-thread/default SIGCHLD wait policy
and monotonic deadline before and after each observation. Reject invalid
or expired deadlines before acquisition; do not return late evidence,
including when acquisition or a read finishes after the deadline. These
are deadline observations, not a hard timer or an interruptible I/O
guarantee. The caller chooses the deadline, must enforce an independent
outer deadline and disposal, and must not treat a successful sample or
normal context exit as a guarantee of continued liveness, readiness,
identity stability or containment. No production cap values are selected.

Permanently invalidate the context on any unsuccessful observation, even
if the caller catches its error. Reentrant observation invalidates the
outer observation even if its inner failure is caught. Callback aliases
and ordinary copies share the same invalidation state. On context exit
invalidate before closing the retained pidfd; failed cleanup is an error,
never retry a numeric FD close. Per-read procfs handles are scoped to
that read. A failed context may still retain its pidfd until exit; it
cannot produce more evidence. A caller body exception propagates on
successful cleanup. No reap, signal, release, migration or launch is
performed by the helper. No claims of native concurrency or arbitrary
asynchronous exception safety, nor protection from untrusted Python
access to internals. This API is for trusted code only.

Tests retain the D2a fixed same-UID direct-child fixtures, verify real
pidfd reuse, non-reaping waitid, close-on-exec and descriptor cleanup,
actual child exit during and between observations, and synthetic injected
deadline, owner/policy, reentrancy, I/O and close failures. Deadline
injection is not proof of actual hard wall-time enforcement. No live
separated identities, manager execution, cross-UID reads, cgroup IO or
effective denial. The manager must still separately retain exclusive
wait/reap responsibility and verify D1 credentials/mappings, readiness,
membership and permissions before any release, and prove cross-UID
cleanup and resource enforcement. Context closure does not reap a
process or prove subtree quiescence.

## Further mandatory gates, not implemented here

1. Review the manager/launch and identity lifecycle separately. Prove
   restricted real credentials for both fixed synthetic processes and
   the trusted controller's ability to provision the verified delegated
   leaf. The worker must be placed before any untrusted work is released.
   Bootstrap code and previously charged resources are not automatically
   contained by a later migration.
2. Prove effective worker denial of cgroup management: no authority to
   modify limits, create or remove groups, change membership, or access
   controller/ancestor control interfaces; no inherited writable handles,
   writable alternate mounts, controller IPC or privileged delegation.
   Require actual bounded negative tests against exclusively owned
   disposable synthetic resources, unchanged limits and membership, and
   positive control evidence that the nominated controller has the
   intended narrow authority. Do not treat an unavailable interface or
   a failed probe as a successful denial. Review namespace, filesystem,
   ACL and descriptor boundaries; identity snapshots alone are insufficient.
3. Review cancellation and cleanup across distinct UIDs. The existing
   same-UID direct-child kill path is not a valid general cross-UID
   cleanup design. Keep the manager's bounded disposal, verify owned
   process lifecycle, subtree quiescence and reaping; separately prove
   actual cgroup.kill behavior before relying on it. Do not grant the
   controller broad signal capability or add a fallback.
4. Only after these gates, prove aggregate resource enforcement under
   bounded synthetic pressure, CPU/wall accounting, descendant cleanup,
   disk/output/decoder bounds, immutable staged inputs and executable/
   database/report provenance. Opt-in scanner wiring, enrollment/render/
   drift and separately authorized private pilot remain separate gates.

No production limit values, target execution, scanner integration,
profile activation, downstream repin or protection change are authorized.
Keep all existing CI/merge and independent-review requirements.

## Kernel references

- [Linux cgroup v2 — delegation and containment](https://docs.kernel.org/admin-guide/cgroup-v2.html#delegation-containment):
  movement permission depends on destination and common-ancestor control
  access; migration is not a transfer of all charged resources.
- [proc_pid_status(5)](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html):
  credential slots, supplementary groups, process/thread identifiers
  and capability/privilege evidence.
- [Linux no_new_privs](https://docs.kernel.org/userspace-api/no_new_privs.html):
  scope and limits of the exec-time restriction.
- [kill(2)](https://man7.org/linux/man-pages/man2/kill.2.html):
  cross-UID signal permissions and the special SIGCONT rule.
