# Ubuntu prerequisites: package admission and generation readiness

| Field | Value |
| --- | --- |
| Author(s) | NetOps Toolkit design |
| Last Updated | 2026-12-31 |
| Requirements | [Approved requirements](requirements.md) |
| Status | Draft |

**Select shared OS transactions for Ubuntu packages and retain owned staging for local files.**
The same plan binds both, but only an owned generation can be activated or removed.
A package transaction can outlive a failed installation. Its outcome must be known,
and the actual consumers must work, before setup can succeed.

## Where setup makes the decision

:::mermaid
flowchart LR
    Resolver["Official observations and family lock"] --> Plan["Full plan and separate grants"]
    Plan --> Admission["Bound input admission"]
    Admission --> Shared["Shared OS transaction or reuse"]
    Admission --> Owned["Owned generation staging"]
    Shared --> Check["Reconcile and probe consumers"]
    Owned --> Check
    Check --> Activate["Guarded activation"]
:::

Today `_OfficialPin.release` retains `host-package`, OS scope and no acquisition
artifact. This is useful metadata, not an installable input. **Keep the current
unsupported result** until the following contracts have real producers and
consumers. This proposal extends [the dependency lifecycle](design.md) and
[its provisioning tests](lld.md); it neither changes the approved scope nor
qualifies any tuple.

| Original consumer | Proposed contract boundary |
| --- | --- |
| `_FamilyPlanning.resolve`, `_FamilyResolver`, `DependencyService.plan` | Keep a single registry selection and lock. Include every required package, external dependency, effect and destination in the preview; missing inputs block execution, not disclosure. |
| `_LockLayout.compile`, `_FamilyContributions.bind`, `_BoundFamilyContributions` | Require a joint **setup-input-v2** binding for mixed plans. Validate the complete owned manifest as before **and** the package input below. Neither subset alone admits a mixed plan. |
| `DependencyService._executable`, `DependencyLifecycle.execute`, `_ScopeReviews`, `AuthorizationBroker` | Admit only the original live plan with an explicit shared transaction occurrence. Review and consume its own categories; never interpret an ordinary stage occurrence as OS permission. |
| `_FamilyDriver`, platform host, `_OwnedFamilyLedger` | Add a distinct shared-operation contract to the driver and host. Route its facts to the shared journal only. Keep verified ownership mandatory for every existing mutating `_HostResult`. |
| `ManagedGenerationHandler.stage`, `ProtectedGenerationFiles`, `_OfflineInstallation` | Consume only admitted owned inputs. Require the original `ManagedStageReceipt` and matching installed tree; no package-manager result enters the owned ledger or supplies a member. |
| Managed resume, `DependencyLifecycle._reprobe`, `DependencyService.verify` | Join current external observations to the exact generation and probes. Resume needs fresh authority; verify returns facts only. |

## What constitutes an admitted input

`setup-input-v2` is a private, immutable binding, not a caller-submitted bill
of materials. Use canonical contract digests over the version and all fields
below. Preserve ordered edges, occurrences and search paths; sort set-valued
keys, rejecting duplicates, ambiguous identities, unknown fields and omissions.
Reference the original records by digest and retain the actual objects for
validation. A digest is not issuer authentication.

| Component | Required identity and validation |
| --- | --- |
| Selection | Registry revision and digest, scope, operation roots, extras, policy and qualification references, lock digest, complete prerequisite-first graph and source observation set. Recompute from the selected public operations; reject cycles, missing, surplus or conflicting selections. |
| Consumer | For each edge bind `_PublisherContext` host platform, layout and platform version; stable host or guest instance and package database root; Ubuntu release, architecture and package architecture; `_Target` role, platform, architecture, exact Python, ABI, ordered wheel tags and context digest. Include `ConsumingContext` ID, interpreter identity and path, effective search and collection paths, driver, image, effective principal and grants. Never substitute host facts for a controller or another guest. |
| Package | Key by database, package name and architecture. Bind official profile, registered origin, suite, component, exact Debian epoch/version/revision, raw metadata identity, package URL, size and SHA-256. Keep package version separate from qualified runtime version, executable path and content identity. A shared node lists **all** consuming edges; incompatible requirements block the plan. |
| Closure | Bind each selected dependency, pre-dependency, chosen alternative/provider, architecture constraint and enabled optional dependency to one exact node. Include installed satisfiers, essential base assumptions, holds, conflicts, replacements, configuration, triggers and service actions. Bind package-manager version, policy, database revision, prior states and exact ordered transaction delta. Reject unresolved choices, inconsistent installed state, unbounded effects, removals or unplanned solver changes. |
| Material | Each changed package requires the exact authenticated payload, protected cache location and file identity, length and digest. Each reused node instead requires matching installed version, configuration status, independently authenticated expected file identities and current measurements. Neither a package database row nor a cache hit alone suffices. |
| Owned destination | Bind original bootstrap contribution, root identity and revision, layout, tools, cache path/presence/identity vector, selected installation specification, manifest digest, generation, members and destinations. Map each external requirement to its consuming generation and context, **not** an owned destination. Reject path overlap or a shared node offered as an owned file. |

**Authentication.** The registered Ubuntu `_OfficialMetadata` client must
match the original allowlisted HTTPS origin and independently retained
`_RegisteredSource` metadata commitment. Require a current Ubuntu release
signature validated against independently approved Ubuntu signing keys for
the pinned suite under the registered trust policy, binding the
exact index by size and digest, then the exact package entry and payload.
Check publisher identity, validity interval and freshness against that policy;
reject stale, revoked, mismatched or unverifiable links. The resolver checks
that the normalized lock and every dependency choice follow from those same
observations. Neither caller pins nor a digest obtained solely from the input
being checked can establish trust.

**Two admission points.** Planning can display expected bytes and effects
without possessing them. Only plan consent permits acquisition. Before any
package mutation or dependent staging, the original setup binding must prove
all required materials, including offline reuse, through admitted acquisition
and protected layout checks. Recheck identity and hash on the actual inputs
at consumption. The platform operation may consume only that closed set,
without fetching, resolving again to different bytes or expanding the delta.
If the inputs cannot be represented and checked, stop before dispatch.

The reviewed plan commits to expected material identities, destinations and
permitted cache transitions, not to future file handles. The final bind adds
only measurements satisfying those commitments. Bind each permit to both the
reviewed plan digest and the resulting input digest; any other difference
requires a new preview. The existing owned manifest covers exactly the owned
projection. Joint admission must account for every selected edge once as
owned or external, with no missing consumer. Validate the original owned
projection without exemptions; a required owned interpreter, tool or asset
cannot be discharged by pointing to an OS path.

**Lifetime.** Only the original `_FamilyResolver` issues `_FamilyContributions`
after validating every observation. Its single bind retains the exact source,
release, client port, transport, target, bootstrap, layout, cache and manifest.
Check issuer retention, process/thread, object identity and content at bind,
executable-plan admission, broker entry and each effect boundary. Use the
earliest applicable publisher validity, observation expiry (at most 300 seconds),
review expiry, permit expiry and original operation deadline. Require a valid
wall clock for publisher validity and a nondecreasing monotonic clock for
budgets. Equality with expiry, cancellation, replacement, restart or clock
regression stops new work. Neither serialization, a new equal client, a probe
nor a late result renews authority. Re-resolve, replan and obtain fresh consent.

## Shared effects and owned files

The proposed **shared-effects-v1** journal is a protected, revisioned factual
record, separate from `netops-family-resources-v1`. Partition it by stable
target and package database, not by generation. Key each attempt by installation,
plan digest and occurrence ID; bind its input digest, lock, affected nodes,
consumer set, root, generation, manifest digest and expected revisions.
Several generations can depend on the same package; none owns it.

Use one transaction occurrence per database and exact delta. The live
driver accepts a result only from the bound platform handler for that
occurrence and input, never from a caller-supplied success flag. The
lifecycle owner alone commits journal transitions under the protected
store's expected revision. Reject mismatched issuer, target, inputs or
predecessor. On restart records are history, not live handler testimony.

| Fact | Sole producer and meaning |
| --- | --- |
| Prior | The trusted platform observer measures the database, installed files, configuration, services, pending reboot and effective permissions before review. Record the revision, exact per-node state including absence, and proposed differences. Matching reusable state needs a fresh observation, **no** issued mutation. |
| Issued | The lifecycle driver durably records the exact reviewed delta, prior digest, grant categories and occurrence references, deadline and transaction correlation before host entry. This marks a **possible** effect, not proof of dispatch, completion or ownership. Persist no live permit. |
| Result | The original platform handler reports transaction identity, completion or failure, known per-node changes and outstanding actions. Only correlated host evidence can attribute an effect to this attempt. |
| Observed | The platform observer independently records the post-state revision and per-node measurements, including unexpected changes and unknowns. Observation establishes current state, not causation. The lifecycle owner compares prior, issued, result and observations before closing the attempt. |
| Owned | The managed stage owner alone reports generation ID, manifest and content digests and cancellation after publication. `_match_installed_receipt` still requires the admitted `i02-installed-generation-v1` receipt, exact generation and descriptor digest, with the actual tree verified. |

Show the full change list, reuse, sizes, destinations, persistent effects and
recovery limits before consent. Bind separate positive grants to the exact
target, plan, prior state, delta, occurrence and deadline for OS changes,
elevation, features, WSL/distribution, VM, virtualization, runtime, image,
service starts, security changes and reboot as applicable. A missing category,
decline or changed effect blocks that operation. A reboot is not implicit in
package consent. Never infer authority from prior installation or possession
of an input.

:::mermaid
sequenceDiagram
    participant Setup as Guided setup
    participant Broker as Lifecycle broker
    participant Host as Ubuntu platform
    participant Ledger as Shared journal
    participant Stage as Managed generation
    Setup->>Host: Measure prior state and exact delta
    Setup->>Broker: Present plan and collect separate reviews
    Setup->>Setup: Validate bound inputs and retained native safety
    opt Shared change required
        Setup->>Broker: Enter exact one-use occurrence
        Setup->>Ledger: Compare revision and persist issued intent
        Setup->>Host: Claim authority and apply only reviewed delta
        Host-->>Setup: Return correlated result
        Setup->>Ledger: Append result to issued occurrence
    end
    Setup->>Host: Observe actual closure
    Setup->>Ledger: Reconcile observations against prior and intent
    alt Settled and current
        Setup->>Stage: Stage and verify owned files
        Stage-->>Setup: Return original stage and installation evidence
        Setup->>Setup: Probe actual consumers and retained native functions
        Setup->>Stage: Activate only on matching revisions and readiness
    else Incomplete or uncertain
        Setup-->>Setup: Retain failure and pending actions
    end
:::

Enter the broker outside the owned-root lock. Under the root lock serialize
against other lifecycle writers, then serialize by target database across
roots and require the platform's own transaction exclusion. Compare current
pointer, journal and database revisions and remeasure the reviewed preconditions.
Consume the exact scope review once alongside the broker permit. Commit issued
by compare-and-swap before the handler claims the occurrence once. Recheck
authority at entry; no durable intent means no call. Reject conflicting pending
work. No toolkit lock excludes an administrator: if the platform cannot bind
the compared state to the actual transaction, deny application.

Use the expected post-state only for **comparison**, never as observation.
Bind the settled journal revision and actual state digest to the generation's
external prerequisites. Persist this join in protected generation state keyed
by root, generation and original manifest digest, with the input digest and
one exact journal reference per database. For reuse reference a measured
prior/observed pair without an issued record. An absent or torn join blocks
the mixed generation; it is not an owned-only generation. Before pointer
compare-and-swap under the root lock,
revalidate that binding, the active and previous generations, owned receipts,
current authority and probe inputs. Any drift invalidates readiness and requires
replanning, with new grants for changed effects. Do not claim an atomic commit
across the OS and generation store.

## Interruption and reconciliation

Keep the first failure, later failures, cleanup failures, active pointer facts,
pending actions and uncertainty separate. A late factual write for the same
issued occurrence is permitted after expiry; a new host effect is not.

:::mermaid
stateDiagram-v2
    [*] --> Prior
    Prior --> Reused: Exact current match
    Prior --> Issued: Durable intent
    Issued --> Pending: Missing or conflicting facts
    Issued --> Reconciled: Terminal facts and measurement
    Pending --> Reconciled: Correlation established
    Reconciled --> Applied: Exact completion
    Reconciled --> NotApplied: No effect proven
    Reconciled --> Partial: Known differences
:::

| Interruption or observation | Required disposition |
| --- | --- |
| Before durable issue | No host dispatch. Preserve the failure. Discard unused authority; resume from fresh measurement and consent. |
| Issued, no reliable terminal result, failed journal write or conflicting revision | Keep pending and uncertain. Block overlapping mutation, dependent activation and automatic retry. A matching prior or desired state alone cannot prove what happened. |
| Resume or late return | Under the same exclusion and revision checks, correlate authoritative terminal transaction facts to the original occurrence and remeasure every affected node and side effect. Append facts once; identical repeats are inert, contradictions remain uncertain. Never reissue while reconciling. |
| Proven no entry or terminal no-effect, with unchanged prior in either case | Close as not applied, retain the original failure. A subsequent mutation needs a newly admitted plan and occurrence. |
| Proven complete plus exact post-state | Close as applied, even after timeout. A failed attempt remains failed. A fresh plan may reuse the measured state after independent functional probes; never repeat the transaction merely because staging failed. |
| Proven partial or unexpected effects | Record known differences and preserve failure. If all effects are accounted for, close as failed with a new plan required; otherwise retain uncertainty. Pending configuration or reboot stays non-ready until separately authorized completion and re-observation. |
| Lost correlation, unreadable journal or unresolved external changes | Report the affected scope and request authorized host reconciliation. Without trustworthy terminal evidence leave pending; neither user acknowledgement nor a successful probe clears it. |

Resume obtains new live bindings and exact consent for new work. It must not
erase historical errors. Uninstall and cleanup act only on proven owned
resources; retain shared history while dependencies or unsettled effects
remain. Never remove a package, reverse a service change or overwrite a
user file on the strength of an issued marker or generation receipt.

## Functional readiness and native preservation

Before a shared change, establish the working native baseline and the exact
dependencies of the active and retained known-good generations. Reject a
transaction that could invalidate those dependencies, alter global Python,
redirect existing executable resolution, or require shared reversal to make
a retained generation usable. Require qualification across intermediate,
failed and completed states, not just a compatible final version. Unknown
maintainer-script, trigger or configuration effects fail this check.

For each actual native and controller process, prove the selected executable,
interpreter, prefix, loader, ABI, transitive libraries, runtime search order,
configuration, permissions, assets and plugins resolve to the admitted files.
Include dynamically loaded libraries, fonts and data used by real operations.
A virtual environment does not isolate system libraries. An extracted tree
would require independent relocatability and script-effect proof; package
hashes alone cannot establish it. This proposal does not select extraction.

Run bounded functional checks in each selected context: native operations
and PDF rendering with assets, controller Python and tool invocation,
collection discovery and use, and selected driver, image and runtime lifecycle
with actual permissions. Recheck retained native functions after changes and
on resume. Probe the staged candidate before activation and the effective
selection afterward. Failed post-activation checks report the actual pointer
and non-success, not assumed recovery. Status never provisions.

Readiness requires settled effects, current exact observations, qualified
tuple, authentic owned generation and passing applicable functions together.
Report native, companion and enhanced tiers separately; unselected enhanced
is `not-requested`. An incomplete selected tier fails the requested install
without hiding working native capabilities. Emit safe operation, step, target,
category and next action; omit raw host output, credentials and live authority.

## Compatibility and acceptance

Mixed plans require explicit support for the new binding, shared effect kind
and journal at every planning, review, execution, resume and activation boundary.
Reject unknown versions and partial support before mutation. Keep owned-only
plans and receipts unchanged. Never downgrade a mixed plan, infer reuse from
a missing record, or migrate old ownership into shared history. On upgrade,
remeasure existing packages as external prior state. An older writer unable
to enforce external dependencies must be excluded before mixed state is
created; otherwise block adoption. Keep public `InstallOutcome` 1.0 as a
projection using original errors, cleanup errors, pending actions, uncertainty
and pointer facts, not a transport for live capabilities.

| Requirements and original tests | Evidence required before support |
| --- | --- |
| FR-001–004, FR-006, AC-001 · T02 | Clean, partial and drifted full plans disclose every source, dependency and effect. Deny missing edges, wrong architecture or guest, changed bytes, substituted issuer, expired review, repeated permit and local-only consent before host entry. |
| FR-003, FR-005–007, AC-001/011 · T03 | Start with a qualified local candidate. Demonstrate real provision, reuse and consuming functions. Inject trust, download, permission, cancellation and expiry faults before and after issue, during host I/O and before durable completion. Prove late success preserves error, ambiguous completion prevents replay and restart requires fresh authority. |
| FR-007, FR-035–036, FR-044, AC-011 · T04/T23 | Race writers across roots and change database or pointer revision. Reject swapped inputs, unprotected state and forged owned receipts. Show interrupted staging, cleanup failure and uninstall preserve shared packages, native usability, inventories, vaults, backups and unknown files. |
| FR-040–044, AC-014/015 · T28 | Independently qualify actual platforms and both tiers, including missing dynamic libraries, wrong executable resolution, pending reboot and retained-generation usability. Prove original recovery, installed examples, help and registry drift checks, real build provenance and final gates separately. |
| NFR-006, AC-001/011 · T32 | Check safe paired boundary events and actionable failure categories, including conflicting late facts. Keep unit tests service-free; simulated effects do not qualify a system. |

**Pending dependencies:** authenticated package material and platform transaction
support, real native and controller qualification, and original recovery proof
remain necessary. Rollback API, witness and native verifier work, archive
extension parsing and source composition, and coverage remain pending and
outside this proposal. No fallback is implied. The current denial remains in
force wherever any required contract or proof is absent.
