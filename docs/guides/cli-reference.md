# CLI Reference

## Saved reports

```console
netops report --input saved-sections.json --preview
netops report --input saved-sections.json --output report.html
netops report --input saved-outcome.json --format pdf --output report.pdf
```

`--input` accepts a JSON object with `sections` (`name`, `type`, `data`) or a
versioned companion outcome. `--preview` loads/validates only the selected
input, without rendering, output mutation, logging bootstrap or device I/O.
The dispatcher returns the actual report command exit, including original
non-success source status. HTML without `--output` prints to stdout; PDF
requires an explicit output. Missing report extras/native PDF libraries return
blocked guidance, never an HTML file disguised as PDF or implicit installation.

Native `--output` preserves the native explicit-file API (atomic replacement,
symlink rejection), not an A02 permission/ownership claim. Companion protected
publication requires the separate exact reviewed output intent. See the
[report API](../api/report.md) for error and remaining qualification boundaries.

This reference follows the commands implemented in the current source tree.
Use `--help` on the installed version for the authoritative, version-specific
argument list.

## Dispatcher

```text
netops <command> [options]
```

| Command | Delegates to |
| --- | --- |
| `scan` | `netops.inventory.scan` |
| `health` | `netops.check.health` |
| `backup` | `netops.collect.backup` |
| `push` | `netops.change.push` |
| `diff` | `netops.change.diff` |
| `tui` | Optional Textual TUI |
| `bastion` | Active bastion management |
| `report` | Saved native/companion report rendering |
| `setup` | Existing full-toolkit dependency setup and lifecycle |
| `ansible` | Explicit seven-area `WorkflowService` adapters |

## Explicit companions and guided setup

```console
netops ansible catalog --json
netops ansible scan --help
netops ansible inventory validate --request selected-request.json --json
netops ansible compare compare --request selected-request.json --mode preview --json
netops setup plan
netops setup apply --root C:\Users\operator\AppData\Local\netops-toolkit
netops setup status --root C:\Users\operator\AppData\Local\netops-toolkit
```

All twenty operations in the shared catalog are discoverable under `scan`,
`inventory`, `vault`, `config`, `health`, `compare`, and `report`. These are
explicit companions, never replacements for native commands. Requests use the
strict version-1 Python schema, including policy/context identities and ordered
scope. Input refs explicitly select local nonsecret files; JSON/YAML is selected
by suffix, except comparison inputs which are text. Bound source digests must
match. File paths are interpreted from the process working directory, not the
request file's directory. The loader uses the original `parser-1`/`vendor-1`
native autodetection convention; it does not invent observations.

`--mode`, when supplied, must match the request rather than silently changing
its intent. Both display modes retain the complete canonical shared schema and
target order. Preview/check performs checked read-only hydration followed by
the original pure planner, without logging/bootstrap, connections or output
writes. Plans can contain explicit unmet preconditions; a valid plan is not
execution success or readiness. Invalid input returns 2, and execution preserves
the shared outcome exit categories (3 blocked, 4 partial, 5 failed, 6 unsupported,
130 cancelled). No exception text or selected input bytes are echoed.

The CLI's default composition loads the real packaged policy for planning but
does **not** compose a qualified controller/admission host. Effectful requests
therefore retain the original service's blocked outcomes, including every
selected target, rather than silently executing natively. This remains an
execution-composition gap, not full seven-area delivery or platform qualification.
The internal CLI/Textual adapters can consume an already composed original
`WorkflowService`; no JSON field, command flag or catalog supplies a host/grant.

`setup` delegates to the existing dependency authority. With no action it uses
the original guided `install`; `apply` is an explicit alias of that same guided
installation, and `status` aliases consuming-context `verify`. Existing
`plan`, `install`, `update`, `verify`, `resume`, `restore`, and `uninstall`
spellings remain available. An omitted root uses the existing platform-specific
user-local state-root owner. `--help` describes scope, enhanced-tier selection,
checkpoints and exact generation/installation identifiers.

Setup remains full-toolkit by default. Displaying a plan or declining/EOF at a
prompt never authorizes provisioning; incomplete scope keeps non-success.
Consequential changes retain separate original prompts and private grants.
Resume/checkpoint restores selection, not consent. Restore/uninstall still use
the original ownership and exact-plan checks. No reusable `--yes`, password,
arbitrary executable or new installation policy is added. CLI setup and companion
entrypoints do not initialize the central log merely to display/validate a plan.

## Discovery

```bash
netops scan --subnet 10.0.0.0/24 --community 'community-string' --output discovered.json
```

At least one target source is required. `--subnet` cannot be combined with `--csv` or `--hosts-file`; if both file options are supplied, `--csv` takes precedence.

| Flag | Meaning |
| --- | --- |
| `--subnet CIDR` | Scan a CIDR network |
| `--csv FILE` | Read addresses from a CSV `ip`, `host`, `hostname`, or `address` column |
| `--hosts-file FILE` | Read one address per line; CSV is also accepted |
| `--community STRING` | SNMPv2c community; default is `public` |
| `--output FILE` | Write the discovered inventory fragment |
| `--format {json,csv}` | Output format; default `json` |
| `--merge FILE` | Merge discovery results into an existing inventory |
| `--skip-ping` / `--skip-snmp` | Suppress the corresponding discovery phase |
| `--user`, `--password`, `--password-stdin` | Enable deep SSH enrichment after discovery |
| `--event-stream` | Emit app-facing JSON Lines; cannot be combined with `--output` or `--merge` |

The scanner requires the `snmp` extra for SNMP identification. Under an active
bastion it switches to TCP/SSH discovery and does not send local ICMP or UDP
SNMP traffic to the remote network.

## Health and checks

```bash
netops health --inventory inventory.yaml --threshold cpu=80,mem=85 --fail-on-alert
python -m netops.check.bgp --inventory inventory.yaml --expected-prefixes 10.0.0.2=100
python -m netops.check.vlan --inventory inventory.yaml --expected-vlans 10,20,30-50
python -m netops.check.interfaces --host 10.0.0.1 --vendor cisco_ios --down-only
```

`netops health` accepts exactly one of `--inventory` or `--host`, plus
`--group`, `--vendor`, `--user`, `--password`, `--threshold`, `--json`, and
`--fail-on-alert`.

The BGP module also supports `--flap-min-uptime` and `--prefix-deviation`. The
VLAN module requires one of `--expected-vlans` or `--vlan-db`, with optional
`--ignore-vlans`, `--check-trunks`, `--json`, and `--fail-on-alert`.

`netops.check.interfaces` is single-host only; it does not accept `--inventory`.

Vendor-specific commands are available as modules:

```bash
python -m netops.check.arista --inventory inventory.yaml
python -m netops.check.juniper --inventory inventory.yaml
python -m netops.check.paloalto --host 10.0.4.1 --audit
```

## Collection

```bash
python -m netops.collect.config --host 10.0.0.1 --vendor cisco_ios --user admin
netops backup --inventory inventory.yaml --output ./backups --workers 10
```

`netops.collect.config` accepts `--inventory` or `--host` (the code does not
enforce mutual exclusion), with `--group`, `--vendor`, `--user`, `--password`,
`--transport {ssh,telnet}`, `--output`, and `--json`.

`netops backup` requires both `--inventory` and `--output`. Optional flags are
`--group`, `--user`, `--password`, `--workers`, `--git`, `--no-alert`, and
`--json`. Use `--output`, not the obsolete `--output-dir` spelling.

## Diffs and changes

```bash
netops diff --before before.cfg --after after.cfg --format semantic
netops push --host 10.0.0.1 --commands changes.txt
netops push --host 10.0.0.1 --commands changes.txt --commit --confirm-timer 5
```

`netops push` is dry-run/read-only unless `--commit` is supplied. Its required
arguments are `--host` and `--commands`; the latter is one device command per
line. Supported safety and connection flags include `--confirm-timer`,
`--vendor`, `--user`, `--password`, `--transport`, `--port`, `--operator`,
`--changelog`, and `--json`. Use `--commands`, not the obsolete `--config`.

For health-validated rollback behavior, use the separate rollback module:

```bash
python -m netops.change.rollback \
  --host 10.0.0.1 --commands changes.txt --commit \
  --rollback-on-failure --validate-health
```

Create a reviewable plan before an approved change:

```bash
python -m netops.change.plan plan \
  --host 10.0.0.1 --desired desired.cfg --current running.cfg \
  --export plan.json
python -m netops.change.plan apply --plan plan.json --approve
```

`plan` requires `--host` and `--desired`; `apply` requires `--plan` and only
makes a device change with `--approve`.

## Credential vault and inventory export

```bash
python -m netops.core.vault init
python -m netops.core.vault set --default --user admin
python -m netops.core.vault get --device core-rtr-01 --groups routers,core
python -m netops.core.inventory export --inventory inventory.yaml --format ansible --output hosts.yaml
```

The vault commands are `init`, `set`, `get`, and `delete`; there is no `store`
subcommand. Store passwords interactively; use `NETOPS_VAULT_PASSWORD` only in
an appropriately protected non-interactive environment. Per-device environment
variables use `NETOPS_CRED_<NORMALIZED_HOST>_USER`, `_PASS`, and `_ENABLE`.

Inventory export formats are `ansible`, `ansible-json`, `ansible-yaml`, `json`,
and `yaml`.

## Active bastion

```powershell
netops bastion connect --host bastion.example.com --username netops --password-stdin
netops bastion status
netops bastion disconnect
```

`connect` requires `--host` and `--username`; optional arguments are `--port`,
`--key-file`, `--password-stdin`, and `--key-passphrase-stdin`. This selection
is workstation-wide for toolkit TCP connections. See [Active Bastion
Routing](active-bastion.md) for security and protocol limitations.

## TUI, reports, and Ansible helpers

Launch the optional Textual TUI with `netops tui` or `netops-tui` after
installing `.[tui]` on Python 3.10+.

The TUI calls the same public scan, health, backup, push, diff, and active
bastion operations as the command line. It provides the following shortcuts:

| Key | TUI operation | CLI-equivalent controls |
| --- | --- | --- |
| `s` | Scan | Saved SNMP/SSH and concurrency defaults, skip-ping/skip-SNMP, JSON/CSV export |
| `h` | Health | Saved CPU/memory thresholds, single host or inventory/group, vendor, JSON report, fail-on-alert status |
| `b` | Backup | Saved worker default, inventory/group filtering, selected hosts, change alerts, local Git history |
| `p` | Config push | Safe pre/post snapshot and diff, SSH/Telnet, port, operator, and JSON-lines audit log |
| `f` | Config diff | Semantic, unified, or JSON output; Cisco, Junos, or flat syntax |
| `j` | Active bastion | Connect, status, and disconnect the workstation-wide SSH bastion |
| `v` | Credential vault | Unlock/create an encrypted session vault; save device, group, or global credentials |
| `o` | Settings | Persist non-secret scan, health, and backup defaults under `~/.netops/tui-settings.json`; `Ctrl+O` opens it from Scan, Health, and Backup |

The main view follows the TUI redesign: a selection-aware device table above a
basic/extended detail pane. With the device table focused, `Space` or `x`
selects the focused row, and `Ctrl+A` toggles all devices. Keeping those keys
on the table prevents selection from falling through to an application-wide
shortcut. Bulk push/backup operations use the selection when present.
`Enter` toggles extended metadata and `c` fetches a running configuration on
demand without storing it in inventory. Credential resolution is device →
group → global for the current unlocked vault session.

Inputs and command editors use Textual's native `Ctrl+C`/`Ctrl+V` and bracketed
paste handling. A terminal emulator or remote client must support bracketed
paste for external clipboard paste to reach the TUI.

### Terminal compatibility

The TUI automatically chooses a conservative display for terminal types such
as `vt100`, `vt102`, and `dumb`. If a terminal advertises itself as `xterm` but
still renders checkbox glyphs or colours poorly, launch it once with:

```bash
netops-tui --compat
```

This uses ASCII selection markers (`[ ]` and `[x]`) and asks Textual to use the
standard ANSI colour palette. The equivalent setting for a shell profile or
saved SecureCRT session is `NETOPS_TUI_COMPAT=1`. It does not change device
connections or inventory data. `textual>=8.2.8` is required because that
release line supports Python 3.14.

The TUI intentionally does not offer the CLI's confirmation timer: it requires
a separate terminal-stdin confirmation after a live change. Use `netops push
--confirm-timer ... --commit` when that safety control is required.

The report generator is a Python API. The executable report interface is the
health dashboard:

```bash
python -m netops.report.health_dashboard \
  --inventory inventory.yaml --format html --output dashboard.html
```

Generate remediation playbooks from a saved health report:

```bash
python -m netops.playbooks.generator generate \
  --from-health-report health.json --output-dir playbooks
```

The generator uses dry-run values by default; `--live` changes the generated
playbook variables and should be reviewed before execution.
