# Build-only canonical PX adapter and private parse diagnostic

## Reproducible policy delivery bytes

The original producer hashes the exact source/contracts bytes and emits
LF-terminated JSON, including the bytes authenticated by `content_digest`.
The four exact paths in `.gitattributes` therefore require LF in checkouts and
Git archives, independently of inherited `core.autocrlf`. Runtime loading must
not normalize or repair these bytes: its strict source pins, bundle identity
and internal digest checks remain unchanged.

Generate both `bundle.json` and `canonical-corpus.json` from canonical LF PX
inputs with the original build-only adapter:

```text
ansible-px-reference --source netops/ansible/policy/ansible_molecule.px --contracts netops/ansible/policy/ansible_molecule.contracts.px --emit-dir EMPTY_EXISTING_DIRECTORY
```

Use the pinned canonical revision declared below and the actual qualified
local executable, not an evaluator substitute or a runtime compiler. Generate
twice into separate empty directories, compare both outputs byte-for-byte,
then copy the exact producer outputs to their existing package/test paths.
Never edit generated source pins, internal digests or corpus headers by hand.
Compare archive and locally built wheel resource bytes to the same canonical
inputs and output; a passing hybrid workspace alone is insufficient. In the
observed predecessor, CRLF PX plus LF JSON loaded locally while raw Git LF PX
did not match the generated CRLF source pins. Historical qualification does
not transfer to the regenerated identities, and local wheel coherence is not
publisher or installed-platform qualification.

## Owned generate output and factual terminal uninstall correction (Nov 20)

The existing `compare.generate` output contract now has its own canonical
`request_effect(save)` selector. The factual comparison rule excludes that
exact operation/mode, so A01 receives one save intent, not a factual success
mixed with authority. Bound parser/vendor inputs and protected-output readiness
are mandatory; the existing output-consent, identity, cancellation and numeric
constraints remain unchanged. Preview/check still proposes no executable effect.
The host's existing `_local_output` predicate also governs endpoint locks:
local generated findings contend on operation/output roots, never an invented
device endpoint. Device/controller routes keep their existing strict locks.

Terminal uninstall success additionally requires factual poststate verification
in the canonical aggregate rule. Ownership and expected-pointer facts are
independently required by terminal reduction, not conferred by a factual
canonical success projection. The two new target-local ownership/pointer examples
deliberately retain factual rule matches while the reducer refuses those receipts.
The pure
reducer accepts its original correlated `StepCompleted` receipt from `Admitted`
without pretending it was `Executing` or requesting another effect. The same
postcheck is required for terminal uninstall from ordinary `Executing`; exact
pending invocation, selected disposition, result counters, revision and one-use
effect receipt still gate reduction. The actual managed handler verifies every
selected tree is absent, remaining references are empty, and pointer/pins still
match under the original broker/root locks before completing the receipt.
Failure preserves removal/reference/error truth and never reports success.

The original pinned compiler/API/grammar, closed profiles and numeric
normalization are unchanged. Seven generate selector examples and four uninstall
postcheck examples extend the retained corpus; the old generate-output example
is retained as a refusal of the *factual* comparison selector. Derived assets
must be regenerated twice and compared, not hand-authored. These changed hashes
do not transfer historical A02/P01 acceptance or establish upstream foundation,
native-library, controller, WSL/POSIX or Molecule qualification.

Lifecycle bootstrap no longer imports the operational YAML hydrator eagerly:
`authorization.bind_plan` imports its unchanged operational `plan_digest` only
when an operational plan is bound. The stdlib-only source setup can therefore
load and display the actual full dependency registry before PyYAML is installed.
Missing production pins still block effects; no installer or registry closure
is bypassed.

## I02 factual terminal/readiness schema increment

The PX cancellation guard admits factual `Activated` completion, without
requesting another effect. The reducer independently correlates its pending
selected effect/receipt and final counters. Readiness fact enums in the Python
validator and canonical Rust input bridge now include `not-requested`; selected
tiers still require ready observations. Rust owns schema/IO bridging, not a
parallel workflow predicate. Bundle/corpus are emitted from the modified
PX/contracts by the pinned compiler, not hand-authored.
These new policy identities do not inherit historical P01/platform qualification.
Fresh independent derivation/installed-source acceptance remains mandatory.

## Checkout test collection and lifecycle refusal

The pytest configuration explicitly adds the checkout root to its import path.
Script-context and safe-path invocation must exercise the current source, not a
previously installed `netops` package lacking the policy module. This affects
checkout tests only; installed-package qualification requires separate
outside-checkout configuration and remains an independent obligation.

Installed P02 acceptance accepts an explicit fresh coverage binding through
`NETOPS_P02_COVERAGE_BINDING`, its SHA256 companion, and
`NETOPS_P02_COVERAGE_ATTEMPT`. The binding hashes the measured report and clean
JUnit result, identifies the branch-enabled command and attempt, and binds all
five runtime policy modules and four original test modules to the consuming
installation. Missing, drifted, partial, skipped or failing operands are refused.
The unchanged line/branch threshold assertion and its negative/restored controls
still execute; a historical `.sdlc` receipt is neither copied nor treated as fresh.
Checkout-only historical fallback is explicitly not installed qualification.
This changes only the test invocation boundary, not the policy profile.

For a lifecycle `StepCompleted` presented in `Observing`, the current
PX-derived rules return `deny` / `policy-rejected` with no matched rule or
effect. The reducer returns the unchanged state and revision, preserving pending
dispositions and consumed receipts. The regression exercises that real refusal
and valid-phase controls; it does not weaken policy to manufacture access to a
later phase guard. No source, bundle, canonical corpus or consent grant changes.
The distinct `Planned` install continuation case really is allowed by the
unchanged selector, but is rejected by the reducer's completion-phase guard with
`policy-event-conflict`. Its regression uses that real allow and an unchanged
`Staging` positive control, not a mocked decision.

The producer remains `tools/ansible_px_reference/src/main.rs`, using canonical
`px_compiler::parse` at revision
`6d367fe673756dabaa6085bc6b5202debaaabe6f`. Its public CLI, expression profile,
contracts, metadata bridge, package outputs and exit codes are unchanged.
The owned build root has a relative `#[path]` bridge to the **same**
`src/event_metadata.rs`; its `main.rs` is not byte-identical to delivered main.

`src/parse_contracts_diagnostic.rs` is a separate, manually compiled diagnostic,
not an automatically discovered Cargo binary, runtime API or producer mode.
It accepts only `--contracts PATH`, reads at most 1 MiB of UTF-8 regular-file
input, and calls the installed pinned parser exactly once. It does not evaluate,
derive, write assets, repair grammar, remove cases, widen a profile, or retry.
An independent launcher must bind the exact current input bytes and hold the
existing non-reparse/read-handle and owned Job/resource protections.

Structured stderr uses stage `ParseContractsDiagnostic`. Input rejection exits
2 with a closed input code. Parser failure exits 2 and retains the **original**
CompileError as both `compile_error` (Debug, including its variant) and
`diagnostic` (Display). Neither field is truncated or replaced. JSON escapes
newlines losslessly. At this pin, `CompileError::Parse(String)` already contains
the original pest diagnostic; unsupported/internal errors may have no span.
No missing location is invented. These private diagnostics can include the
offending fixture excerpt: keep them local in the existing bounded transcript,
never use real credentials or publish them. There is no metric emission.
Unexpected parse success exits 0 and stops without derivation or validation.

The proposed smallest build uses the installed rustc and existing qualified
offline `px_compiler`, `tracing` and `tracing_subscriber` rlibs. It must not
rebuild dependencies, use incremental/debug outputs, download, change caches,
or launch outside the existing reviewed Job runner. Output and all temporary
files belong under the owned task root. Exact library/tool/source operands,
fresh IDs/time bindings, measured finite growth and capacity require independent
review and admission before any compiler or diagnostic launch.

Writing this source is not execution evidence. Historical producer/test builds
and 170-case assets do not prove the current 215-case contracts. Current P01
and its 19 dependents remain unqualified/locked pending genuine runtime proof.

## Exact authored grammar repair (local, runtime proof pending)

The actual diagnostic retained the original pinned `CompileError::Parse` at
253:5 on `- input:`, expecting EOI or a declaration. In the bound 199932-byte
contract document, line251 was blank and line252 a standalone comment after
the dependency-readiness contract's third example. At this pin, whitespace
skips only spaces/tabs and comments do not consume their newline. The
`("-" ~ example ~ NEWLINE)+` repetition therefore ended; the document consumed
the blank/comment separator, then rejected the next list item as a statement.
This is a demonstrated authored-layout defect, not unsupported metadata or
AST value lowering. `build_contract`/`build_example` consume only the
examples nested under the parsed declaration; they do not reconnect a list
after a document separator.

The same interruption preceded 25 added restore examples at the original
lines291–294. The repair relocates the three explanation lines before the
two affected declarations and removes only those two interior blank lines.
It preserves CRLF, all 215 complete input/expect pairs and their declaration
ordinals. The other19 additions were already contiguous; no block of all45
was moved, rewritten, duplicated or removed. The separate 233 host vectors,
closed profile/operators and strict nine-event metadata module are unchanged.
No producer, grammar, builder or diagnostic-framework change is needed.

The run-local `nov13-pinned-span-repair-artifact-v1.json` records exact raw
before/after hashes, identical ordered-example and noncomment-content
digests, original170 retention evidence and the unchanged semantic index.
The semantic tests bind that unchanged index to the corrected contract hash
through this exact artifact; they do not bypass stale-source checks or
interpret a hash comparison as canonical execution.

Authored regressions check the exact full-document list layout and require
the real pinned adapter to distinguish document-boundary separators from
interior blank/comment placements. They have not run. Fresh independent
review and admitted native derivation twice, drift/package checks, all23 Rust
and full selected plus semantic pytest remain necessary. The retained
diagnostic wrapper exit1 (`Exactly one compiler and one new diagnostic`)
remains failed despite its genuine compiler0/parser2 original-error evidence.
No P01 qualification, dependent unlock or campaign completion is claimed.

## Historical installed-package preparation boundary (Nov 13)

Preparation and repair passages below retain their pre-execution context;
the current independently verified installed slice follows them.

The preceding diagnostic/grammar sections retain their authored historical
context. Current independently reviewed runtime facts are the actual current
215-case twin derivations, 23 Rust tests plus six exact bodies, and 983 pytest
tests plus 18 subtests, as scoped by `nov13-terminal-proof-review-v1.json` in
the active run; the overall wrapper remains exit1 while the suite exited0.
Those native facts alone are not installed-package proof.

`pyproject.toml` now names exactly the three PX runtime resources under `netops`
and restricts package discovery to `netops*`. `MANIFEST.in` retains build-only
reference-tool Cargo inputs/Rust source and the current canonical corpus in
the sdist. No native compiler/executable is included in the wheel, and runtime
compilation remains forbidden. Source, contracts, bundle, corpus and original
requirements are not rewritten by this packaging change.

The task-owned `nov13-installed-proof-harness-v1.py` stages current sources
before setuptools can alter metadata. It builds a wheel, and separately builds
an sdist from another clean stage, validates bounded regular archive members,
and rebuilds that sdist into a wheel. Archive extraction is used only for the
sdist rebuild, never as an installed-wheel substitute. Each wheel is normally
installed with pip into its own fresh pip-free non-reparse venv. Existing local
setuptools and pip are read in place through explicit interpreter paths; no
dependency acquisition/install, .pth loading in the builder, shared cache or
global-site mutation is permitted. Backend imports are probed by actual
commands, including the bounded existing-local alternative.

Verification runs from the drive root, outside checkout, with isolated Python,
no user site or inherited Python/pip overrides. Real installed modules,
distribution metadata, base entry-point import and `importlib.resources` asset
origins/hashes are required. Both module and console `--help` are effect-free;
no scan or device connection is invoked. Optional TUI entry-point metadata,
not optional dependency/runtime import, is checked. Three missing-asset
negatives require actual file-not-found failure and hash-preserving restoration;
the checkout-source injection requires the exact source-leak rejection before
the final restored installed check.

Execution is not authorized by writing the harness: its independent review
receipt must bind current implementation/source/tool bytes, owned root and
unchanged cap1260503843/trigger924959523/reserve335544320 counted once.
The finite16MiB work envelope is a planning bound, not a measured peak.
Full-scope current accounting and capacity checks stop growth; command logs
are bounded, direct children are assigned suspended to fresh kill-on-close
8GiB Jobs using retained primitives, and terminal held identity/empty owned
Job checks precede handle closure. Sampling is not a continuous-peak claim.
The shared point-limit predicate is unconditional before parent growth stages
and commands, after every stopped command's held-child/Job cleanup, and against
the final measured snapshot before successful status. Fast child exit or growth
after the last live sample cannot bypass quiescent checks. Failure receipts and
earlier failures remain failed. The exact outer launch uses existing activated
`python -I -B` to `subprocess.call` the pinned Program Files WindowsApps Python
with `-I -B`; direct PowerShell launch is a retained Access-denied failure, not
a supported future tester command. No privilege, permissions or tool-copy remedy.
All outputs are preserved under the exact owned root; cleanup requires a
separate ownership/non-reparse/hash check, not automatic deletion.

The package harness does not use the historical native runner. A prospective
`nov13-embedded-refresh-adapter-v4.py` changes only its demonstrated live
integer-PID/string-PID consumer to the shared strict identity predicate.
It additionally requires the matching retained/stopped terminal identity;
missing/ambiguous/wrong/foreign/nonterminal controls are authored against the
actual repaired consumer loop. Historical adapter/manifest/receipt bytes and
image allowances are unchanged. Future native reuse requires a fresh reviewed
binding to that repair, never the old runner binding.

Historically, this preparation performed availability/resource probes only, not product
installation, test execution or self-approval. P01 remains unqualified and all
19 dependents remain locked. Original45FR/15AC/6NFR/33tests,12PX,21tasks,
4groups,7areas and both tiers remain; B01 is compatibility debt, not foundation
compliance. Lock/license/release obligations and B02 retain their owners.

### Historical installed proof terminal repair (Nov 13, before retry)

This section records the pre-execution repair state. The later verified
installed result is recorded in the current continuation below.

The actual first wheel command created a 258610-byte wheel (SHA-256
`e7ca2c01b85341fe45e6c1b33e1d4bc2205d233b93bf8a6e56cee50d96e55bc3`),
then failed in cleanup: retained `a22.identity` delegates to `a21`'s
`QueryFullProcessImageNameW`, which returned WinError31 after exit.
That failed attempt remains failed under `installed-proof-nov13-v1`; neither
installation nor sdist execution occurred. Later PID absence does not prove
termination and does not repair its receipt.

The prospective `nov13-held-terminal-identity-v3.py` uses only the same unclosed
Popen handle's `GetProcessId`, `GetProcessTimes`, `GetExitCodeProcess` and
zero-time `WaitForSingleObject` for terminal evidence. PID/creation must match
the live identity; exit time must be terminal, exit code must match Popen and
not STILL_ACTIVE, and both signal checks must return WAIT_OBJECT_0. Unknown
API failures, mismatches and nonterminal results reject without fallback.
Image/hash, OS parent and exact owned Job are verified while suspended before
resume, with identity stability checked across assignment. Terminal receipts
explicitly label image/parent/Job provenance as retained live observations,
not new terminal API observations. The same Job must become empty before
its handle closes. Historical child-execution sources are unchanged.

The fresh absent `installed-proof-nov13-v2` route requires new independently
reviewed byte-bound admission. It reads the preserved wheel in place only
after its exact hash and original wheel-relevant source bindings match.
Staged policy test Python files are not wheel inputs (`include=["netops*"]`);
all other original inputs, including metadata, assets and canonical oracle,
remain bound. The new admission separately binds current tests' staged bytes.
The failed receipt is provenance input, never admission or terminal authority.
One fresh source stage builds the sdist; a separate expanded sdist builds
the second wheel. Two fresh pip-free venvs still use normal offline pip
installation and outside-checkout module/assets/entrypoint/negative checks.
No archive extraction substitutes for wheel installation.
The tester route first runs an inert Python child through the exact command
cleanup path before either new sdist building or installation. Its terminal
receipt must succeed independently; this preparation has not run that smoke.

The retry planning envelope is **12MiB inclusive of a 1MiB final receipt
reservation**, plus **1MiB** external journal allowance. It is not a measured
peak. Cap1260503843, trigger924959523 and reserve335544320 counted once are
unchanged. Fresh full-scope accounting must satisfy
`charged + 12MiB + 1MiB < trigger` before creation; the same point limits
continue before/after commands, parent writes and finalization. No automatic
cleanup, cap expansion or reuse of the old root/admission is allowed. Unit
controls and actual process smoke/installation remain independent tester
work; preparation and syntax/lint do not qualify P01 or unlock its 19 dependents.

### Historical installed proof final binding repair (Nov 13, authored only then)

The initial admission and final drift comparison now call the same ordered
`input_bindings` constructor. Both retain the harness, checker, containment,
activated bootstrap, terminal helper, retained wheel, retained failed result
and staged source inputs. Finalization re-enumerates sources and revalidates
retained-wheel provenance; no input is dropped to make comparison succeed.
The prior final comparison omitted the terminal helper, wheel and failed
result, unconditionally rejecting an otherwise unchanged retry.

Authored controls extract the actual initial assignment and final require,
accept unchanged complete ordered inputs, reject same-length byte drift in
each operand and reject added source membership. At that preparation checkpoint
they had not been executed; the current continuation records later execution.
Prior terminal repair, held-handle rules and failed historical receipts are
unchanged. A fresh independent admission must bind these exact new harness
and staged test bytes (and current full source/tool operands), then require
all authored controls, the six historical independent controls and the exact
real inert held-child smoke before any full product proof. Earlier probes
and admissions are not current-byte execution authority. No fresh large
resource probe, build, install or test was run for this surgical repair.
The 12MiB inclusive work plus 1MiB external allowance, unchanged cap/trigger
and single reserve remain; P01 and its 19 dependent locks do not advance.

### Current scoped installed proof (Nov 13, independently verified slice)

`local-campaign-p01-evidence-v1/nov13-installed-proof-execution-evidence-v4.json`,
`nov13-installed-proof-final-review-v5.json` and
`nov13-current-p01-closure-ledger-v2.json` supersede only the historical pending
installed-execution state above. Both normal offline pip routes passed:
retained source-built wheel→fresh venv install, and separate clean
source→sdist→rebuilt wheel→fresh venv install. With cwd `C:\` outside the checkout,
both resolved installed modules/metadata/resources, current three asset hashes
and provenance, **215** examples, and base console import/help. Archive
extraction is not installation; optional TUI metadata is not TUI execution.

The retained v1 wheel is 258610 bytes, SHA-256
`e7ca2c01b85341fe45e6c1b33e1d4bc2205d233b93bf8a6e56cee50d96e55bc3`;
the separate v2 sdist is 280490 bytes,
`6ae8270eb71c20e67d8357afb8604660a34e714f7463ec126379f7f23c3275a8`;
the rebuilt wheel is 258610 bytes,
`1962433fc2bf220fa76dcb7ad0c4f7b440b5ad6d9fde5c6efd26707ffdc59526`.
Wheel byte equality is not asserted. The original WinError31 failed attempt
remains failed and never installed. The v2 real inert held-child smoke passed
before product work. Actual pytest was **109 passed, exit0**, plus **six
independent controls** passed; the stale66 post-test wrapper failure remains
failed, with actual109 reconciled in `nov13-installed-proof-unit-reconciled-v4.json`.
Ten actual installed rejection controls and two restored positives passed;
missing assets and checkout/preloaded-module contamination were rejected,
then held assets were hash-checked and restored.

Raw `.sdlc/p01-cargo-fb1f9495/installed-proof-nov13-v2/result.json#/commands`
contains the **23 scoped held-child/owned-Job** command receipts, including smoke
at index0. The v4 execution receipt binds that result, unit receipts and both
routes' installed/restored logs named in `docs/api/ansible.md`. Its `resources`
records finite measured points: cap1260503843, trigger924959523,
reserve335544320 counted once, actual installed work10643118 bytes including
final result, execution-final charged918514434 and evidence-audit918826574.
These are retained receipt measurements, not fresh measurements here, continuous
peak, universal descendant coverage or global cleanup proof.

The reviewed current-byte admission/test authority was prospective execution
authority, **not new explicit user install consent**. No rerun occurred in this
documentation correction. Historical native wrapper1/suite0 and the749
direct-child supplement remain separate, as do retained23Rust+6numeric controls,
983pytest+18subtests and215-case twin derivations. The two native main roots
are separately bound, not claimed byte-equal.

The independent reviewer verified installedPX01 only. P01 remains unqualified
pending independent review of these documentation bytes and coordinator
acceptance of actual full P01; P02 and all19 dependents remain locked.
B01 compatibility debt is not foundation compliance. Delivered-lock,
license/release and manual B02 owners remain; full campaign, platform, TUI,
Molecule, CI and PR qualification are not implied. No production interface,
cross-repo contract or observability contract changes in this continuation.

## P02 local runtime boundary (implementation, not qualification)

The later coordinator receipt `nov13-p01-local-acceptance-v1.json` accepted the
local P01 prerequisite. Earlier lock statements above remain historical.
P02 adds only the toolkit-owned pure Python reference core under
`netops/ansible/policy/{__init__,contracts,loader,engine}.py`, with same-package
`_validation.py` centralizing the closed fact/event/numeric predicates shared
by load, decision and state restoration. The accepted PX, contracts, generated
bundle, corpus and build helper are not edited. Their installed proof still
binds its original exact revision, not this new runtime source.

`load_policy(bytes, bytes, bytes, PolicyIdentity)` independently checks packaged
identity, raw asset hashes, producer content digest, full one-to-one
declaration/path manifest, declaration order, every expression/action and every
example before returning an immutable `PolicyProgram`. Expression validation
visits dead branches; examples retain the nine full-event variants while
accepted target-local sparse fixtures remain loader-only data. Source bytes
are identity operands, not parsed with a second PX parser. Only the producer's
compact sorted UTF-8/LF representation is accepted; content-hash verification
removes the exact root digest member from original bytes so Python cannot
normalize the producer's float spelling.

`LocalReferencePolicyEngine` implements exactly `LocalPolicyPort.decide` and
`reduce`. Frozen dataclasses/string enums and recursively immutable mappings
carry typed, credential-free values. Unknown paths/fields, missing applicable
facts, duplicate identifiers, profile/reducer drift, invalid metadata,
unrepresentable counters, nonfinite values, mixed comparisons and float equality
fail closed before a result can authorize anything. The interpreter supports
only literal/path/not/paren and the eight closed boolean/comparison operators.
There is no dynamic action map, callback, `eval`/`exec`, executable, I/O, clock,
bootstrap or external-runtime dependency.

Program admission requires exact recursive DTO classes: mutable lookalikes and
subclasses are rejected before their fields/equality can become retained actions.
The loader stores original source/contracts/bundle bytes as a private
`PolicyProgram` field excluded from init, repr and comparison. Construction
revalidates their original hashes and reloads the full projection, then compares
all public program fields. A second asserted digest or a frozen semantic copy
cannot attest the old identity. No public constructor/wire signature, canonical
asset, profile or host admission contract changes; callers reload rather than
construct or replace programs. The bytes are immutable local proof, not secrets,
qualification or a Python sandbox boundary.

Constraints precede rules. Missing admit denies. Conflicting/duplicate actions,
multiple transitions/dispositions/effect rules and evaluation-budget exhaustion
raise without returning partial effects. Rule IDs are sorted/unique; intents
retain source/action order. `reduce` validates restored identities, namespace,
revision, selected disposition index and pending invocation/effect correlation;
it proposes the old expected revision and a new frozen state. Duplicate last
events produce no repeat intent. Final aggregation requires exact complete
selected coverage, including policy-derived failed health dispositions.
Dependency/qualification outcomes do not overwrite their lifecycle phase.
No checkpoint, reservation, grant or dispatch is produced by reduction.

Intermediate completion counters allow a pending remainder and are checked
against the complete selected disposition index after recording the one
correlated invocation/effect. Final counter consistency is reserved for an
actual complete outcome with no pending selected entry, no remaining lifecycle
occurrence and no next intent. Pending entries and once-only receipts survive
continuation. Only the frozen selectors' additional StepCompleted cases extend
normal phases: Verified/install activation, and Admitted/uninstall uninstall or
pointer restoration. This does not broaden other wrong-event/phase cases or
implement trusted occurrence-prefix hydration (still A01/A02 and I01/I02).

A health pass cannot overwrite a failed, blocked, unsupported or cancelled
observation disposition. Successful factual work still fails/marks unsupported
under its health finding; factual failures keep their category and digest.
The combined observation summary uses failure, cancellation, unsupported, blocked,
then success precedence. Subsequent final counters must cover those factual and
policy-derived dispositions; a healthy reading is never connectivity proof.

The host broker/CAS, original deadline, trusted evidence, consequential receipts,
actual activation, cancellation and pending-effect reconciliation are not
implemented by P02. Pure allow is neither qualification nor a permit. The
engine emits no log/metric side effects; authorized execution must later
emit paired safe telemetry under the existing contract. No cross-repository
wire surface is introduced.

See `docs/api/ansible.md` for constructors, safe errors and exact profile bounds.
The implementation artifact is
`.sdlc/runs/it-s-now-time-to-implement-full-ansible-and-mole-20261104-225210156-fb1f9495/local-p02-implementation-artifact-v1.json`.
Independent differential/host tests, >=80% line/branch coverage and review
remain pending; this section is not a test result, P02 completion, downstream
unlock, installed-package proof or foundation-compliance claim.
