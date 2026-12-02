# Ansible source-example packaging contract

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
No launch environment, host admission, cancellation or cleanup semantics change.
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
