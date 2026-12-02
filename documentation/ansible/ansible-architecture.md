# Ansible source-example packaging contract

## Unified public surfaces (source increment, not acceptance)

The unified `netops setup` route delegates to `netops.setup.main`; `netops
ansible` generates seven-area/twenty-operation help from the existing
`CAPABILITIES`, then uses the original `WorkflowService` for plans/outcomes.
The private `netops._companion` module is only checked-file hydration and
presentation composition, not another workflow/policy/authorization owner.
CLI validation/planning does not bootstrap logging or owned storage.

`NetopsTUI.action_companions` is registered in the same public-operation manifest.
Its separate screen uses this adapter, and its setup worker forwards individual
exact challenges/responses to the original dependency setup interaction. The
new optional `ask`/`display` keyword ports on `netops.setup.main` default to
the original console interaction and neither issue nor reconstruct private
grants. `apply`/`status` explicitly alias original guided `install`/`verify`;
all existing setup actions and trusted `SetupMetadata` remain unchanged.

The default companion surface composes the actual packaged pure policy but
not a controller/admission host. Preview/check is usable through existing
native projections. Effectful execution retains the original service's
complete blocked outcome/exit 3. Injecting an already composed service preserves
its real output schema and exits but cannot itself supply authorization.
This remaining composition gap is explicit, not a fail-open native fallback
or a claim of full product delivery. See the updated
[CLI](../../docs/guides/cli-reference.md) and
[Textual](../../docs/guides/tui.md) guides for file/mode/consent boundaries.

## Default Molecule prerequisite closure

The dependency authority registers daemon-free lifecycle tools separately as
`intent.molecule.default:test` / `companion.molecule` in the companion tier.
Default full-toolkit scope therefore includes controller-context Molecule module
and CLI probes, with controller Python, Ansible core and the existing platform
receipt boundary. No native interpreter fallback or platform grant is introduced.
The existing `intent.molecule:test` / `enhanced.molecule` selector is preserved:
its additional plugin, container runtime and image remain opt-in. Exact native
or Ansible-only selection does not acquire Molecule prerequisites.

Registry consumers, operation closure and generated dependency documentation
share the existing authority and digest. Planning and service-free probe controls
do not establish installation, a real lifecycle run, support qualification or
acceptance; the qualification lock remains unchanged and unqualified.

## Fixed-template compatibility

The programmatically loaded play copies the fixed source before marking only
its literal `{{ netops_handle }}` expression with the public
`ansible.template.trust_as_template` API. Attribute absence alone selects legacy
handling for older supported controllers; import or trust-call failures do not
silently downgrade. No inventory handle, device output or bootstrap input is
trusted. Ansible remains an optional lazy import, with no minimum-version change.
Existing raw-source runtime pins must reflect the installed runner bytes.
Mock API checks are not installed action/admission qualification.

## Quiet callback compatibility

The fixed runner registers its installed callback directory and selects
`netops_quiet` by the stable fifth positional `TaskQueueManager` parameter.
Ansible 2.16 names it `stdout_callback` and accepts a name or instance;
2.21.2 names it `stdout_callback_name` and loads a name. A no-op
`CallbackBase` subclass preserves quiet task-result handling on both APIs
without a version guess, keyword retry or private queue-field mutation.
Additional callbacks are disabled explicitly; safe results remain private
broker messages, not stdout. The callback source joins the required installed
runtime pins, preserving the existing fail-closed installation boundary.
The replacement launch environment omits `ANSIBLE_CALLBACKS_ENABLED` rather
than passing an empty string (or string `[]`). The observed Ansible 2.21.2
loader treats an empty override as an empty plugin name and raises before
host admission. The validated empty owned config supplies the actual default
empty callback list. Parent callback settings are not inherited;
`ANSIBLE_LOAD_CALLBACK_PLUGINS=0` and the queue's additional-callback disable
remain explicit. Host admission, cancellation and cleanup semantics are unchanged.
Source/seam checks do not replace fresh installed-package qualification.

## Operation-owned Ansible configuration

The broker exclusively creates an empty `ansible.cfg` (0600) beneath its unique
0700 operation directory. Before runner launch, bootstrap checks the recorded
device/inode, regular-file type, empty size, mode and single link. Missing,
modified or replaced configuration fails before launch; setup errors do not
permit native work. The runner's explicit `ANSIBLE_CONFIG` selects this file,
not `/dev/null` (which Ansible rejects for lacking a supported suffix).
The isolated interpreter, fixed environment and `/` cwd are unchanged; no
user configuration is selected or copied.

After runner teardown the broker checks the same ownership contract before
unlinking this exact file. Tampering or failed removal is a cleanup failure,
not permission to recursively delete unknown residue. Existing primary failure,
cancellation and cleanup precedence remains intact. Windows-hosted mock-launch
and filesystem tests do not establish installed Linux dispatch or platform
qualification; independent fresh installed-runner verification remains required.

## Missing worker results after cancellation

The original worker classifies only missing **unissued** results with a
recognized `cancelled` reason as cancelled. Shared aggregation and its callers
are unchanged: no inference from arbitrary aggregate errors is introduced.
Completed broker results bypass this synthesis; issued mutations remain
failed/remote-state-uncertain. Cleanup failure still determines failed aggregate
status when no selected work completed, while completed plus incomplete work
remains partial. Public exits remain 130/5/4 respectively; private transport
completion remains process exit 0. Service-free worker-boundary controls exercise
these distinctions without claiming platform or installed-package qualification.

## Role-scenario driver discovery

All five role scenarios use the built-in `default` entry point (implementation
`molecule.driver.delegated:Delegated`) with their existing unmanaged/local
options. Official Molecule v6.0.0 and v26.6.0 package metadata register that
name, not `delegated`. No lifecycle action, verification assertion, dependency
range or qualification receipt changes. See the [API guide](../../docs/api/ansible.md#molecule-driver-discovery-not-platform-qualification)
for execution hazards and evidence limits. Driver discovery alone does not
qualify roles, devices, installed packages, protected handoff or either tier.

This reference covers only consumer example availability in source
distributions. Runtime integration boundaries remain documented in
[the Ansible API guide](../../docs/api/ansible.md).

The setuptools source manifest explicitly includes exactly these existing
consumer files:

- `examples/ansible/collect_facts.yml`
- `examples/ansible/inventory.yaml`
- `examples/ansible/run_commands.yml`

They belong beneath `examples/ansible/` in the extracted sdist, making the
samples available without a repository checkout. The selection uses explicit
file directives, not a broad examples/source glob or private-artifact inclusion.
This contract does not promise wheel-installed examples or change runtime
package discovery, versioning or release workflows.

Source selection is not proof of rebuilt archive contents, installation,
controller readiness, example execution, artifact authenticity or complete
Ansible/Molecule/platform qualification. Separate tester-owned archive and
outside-checkout checks remain required; retained failed artifacts and
assertions are not superseded by this source repair.

The separate source-only dedicated verifier launch contract is recorded in
[Nov22 verifier context](nov22-verifier-context-architecture.md). It preserves
the existing runtime trust limits and does not constitute execution acceptance.
