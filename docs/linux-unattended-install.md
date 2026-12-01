# Prepare an unattended Debian or Ubuntu installation

This is a generic placeholder checklist for a fresh installation. It does not
approve a package, repository, endpoint, VM, or enrollment layout. **Stop before
installation:** this candidate has no approved production layout contract or
verified method to prevent install-time startup. It supplies a read-only refusal guard and
isolated hostile fixtures, not an installer.

Existing trial freezes, all34, and gate425 remain unchanged. OUEM-24/card598 does
not authorize a trial, credential access, service action, or permission repair.
The card599 VM owner envelope below is proposed only and has not been executed.

## Resolve the deployment inputs

Record these inputs in the authorized deployment definition. Keep this public
checklist free of real endpoints, credentials, and private environment details.

1. Select the exact supported Debian or Ubuntu release and CPU architecture.
2. Approve the intended OpenUEM environment, DNS names, TLS trust chain, server
   identity, required ports, and connectivity checks. Do not bypass TLS checks.
3. Approve the tenant and site together, or explicitly approve default placement.
   Obtain identifiers from the intended environment; do not infer them.
4. Pin the package name, architecture, version, source URL, and published checksum.
   Approve the repository signing identity and independently verify its fingerprint
   and provenance. A checksum copied beside an untrusted artifact is insufficient.
5. Obtain the selected package metadata, complete file manifest, and all maintainer
   scripts from the public selected artifact through a separately authorized review.
   Record immutable evidence. Do not infer packaging from the agent's Go paths.
6. Establish a complete layout contract covering the agent and updater: all package
   names and historical aliases, service identities, unit aliases and templates,
   unit search paths, drop-ins, generated/transient units, executables, process
   identities, installation directories, configuration, and enrollment paths.
   Include historical and local override locations. If completeness is unknown,
   stop. This checklist does not supply that contract.
7. Establish whether installation or an upgrade can start either component through
   maintainer scripts, triggers, dependencies, timers, sockets, or another launcher.
   Obtain an approved mechanism that prevents startup before enrollment placement.
   If autostart safety is unresolved, stop before installing anything.
8. Resolve the runtime identities for both services and compatibility with the
   approved root-only enrollment storage. If either identity cannot use that
   storage safely, stop for design review. Do not loosen access, change ownership,
   or repair permissions to make installation proceed.

## Run the refusal guard before any mutation

Run the guard from the reviewed checkout with a trusted shell and Python 3:

```sh
sh scripts/linux-enrollment-preflight.sh
```

The current live command always exits `2` with a missing-approved-layout refusal,
without querying services, packages, processes, or enrollment paths. Missing
Python 3 also exits `2`. Treat every nonzero result as STOP. There is no production
clear result in this candidate. Do not suppress the exit status or substitute a
fixture result for host inspection.

Run this step before repository, keyring, debconf, package, directory, credential,
ownership, or permission changes. The guard contains no install, write, chmod,
chown, service-control, repository, keyring, or debconf operation. It does not
request elevation. It does not inspect credential contents.

A future production adapter and layout need separate approval and tests. They
must establish complete successful absence across every approved identity and
location. They must check service load evidence **and** unit-file evidence,
including masked, disabled, failed, inactive, and updater-only remnants. Any
package database record, including partial or residual configuration, is evidence.
A missing executable on PATH cannot establish absence elsewhere. Process queries
must cover both components completely. Existing install/configuration paths and
dangling symlinks are evidence. Inaccessible ancestors, missing tools, malformed
output, warnings, unknown states, and failed queries require refusal. A nonzero
query must never mean absence.

## Preserve the installation and enrollment order

Do not execute this phase until the preceding gaps have approved resolutions and
a separately reviewed production preflight passes. This document intentionally
provides no package or service commands.

1. Install the approved, verified package **before** placing enrollment credentials,
   using the approved method that prevents maintainer-script autostart.
2. Have the authorized owner verify that both the agent and updater are stopped
   and cannot start during placement. If either state is unknown, stop.
3. Have the authorized owner place the environment-approved enrollment material
   only at the approved paths, under the approved access policy. Never place a CA
   signing key on an endpoint. Do not log, echo, or commit private material.
4. Obtain separate authorization for startup and admission validation. Confirm the
   intended server, placement, service identities, and enrollment outcome within
   that envelope. A successful preflight alone authorizes none of those actions.

If existing evidence is found, route the endpoint to an approved recovery or
upgrade procedure. Do not remove remnants or repair permissions with this guide.

## Reproduce the isolated verification

On a host with writable ext4 scratch at `/var/src/_scratch`, a trusted `findmnt`,
POSIX shell, and Python 3, run:

```sh
TMPDIR=/var/src/_scratch TMP=/var/src/_scratch TEMP=/var/src/_scratch \
  sh -n scripts/linux-enrollment-preflight.sh
TMPDIR=/var/src/_scratch TMP=/var/src/_scratch TEMP=/var/src/_scratch \
  sh -n scripts/test-linux-enrollment-preflight.sh
TMPDIR=/var/src/_scratch TMP=/var/src/_scratch TEMP=/var/src/_scratch \
  sh scripts/test-linux-enrollment-preflight.sh
```

The fixture runner verifies ext4 before creating a unique scratch directory with
`mktemp -d`. It creates synthetic adapters and data only, invokes no host service,
package, or process adapter, and requires no daemon or root. It snapshots fixture
file contents, modes, owners, link targets, link counts, and modification/change
times before and after each case, including a mutation sentinel. Access times are
excluded because reading may change them. It removes only its own scratch data.

The guard's `--fixture-root ABSOLUTE_SYNTHETIC_ROOT` option is for this runner.
It never clears a host. The synthetic contract uses `example-agent.service` and
`example-updater.service`, five adapter categories, and six relative filesystem
probes visible in the scripts. These names are placeholders, not assertions about
OpenUEM packaging. Each adapter response must be a unique-key JSON object with
exactly `schema: 1`, `complete: true`, and `records`. Both load identities must say
`not-found`; every other category must return an empty list. Successful exit,
empty stderr, and well-formed output are mandatory. Only this bounded fixture
contract can print `FIXTURE CLEAR`. Tests cover nonempty and malformed records,
query errors, inaccessible or invalid ancestors, missing adapters, and dangling
or looping links. The test adapter runs isolated Python, without bytecode writes. These adapters
are trusted executable code. Python `-I`, a reduced environment, and the timeout
are not a sandbox: adapters retain filesystem and process authority and may
access the network. Do not supply untrusted adapters.

The legacy normalized fixtures do not verify Debian status parsing or systemd behavior,
OS support, live absence, runtime identity compatibility, or autostart suppression.
Trusted hosted Go Linux/Windows compile and PowerShell documentation checks do not
replace these Linux fixtures. No CI workflow changes are part of this candidate.

## Propose the card599 read-only owner verification

This envelope is a proposal for separate owner approval, not an instruction to
execute it now. It would name the already enrolled pilot through its authorized VM owner,
the exact reviewed guard revision, allowed read-only queries, and evidence
retention rules. Expect refusal and no mutation. Compare permitted public
service/package/path metadata before and after without reading credentials or
logs. Reuse completed metadata and admission evidence recorded on card412; do
not repeat those checks without a new concern. The current live guard can only
refuse for its missing layout contract, so it cannot yet prove detection of the
pilot installation. Production adapters and layout review must precede that
verification. Unknown results stop the work.

Exclude credential reads or placement, package/repository/keyring/debconf changes,
service/process actions, permission repair, and private trial access. Any later
installation or runtime test needs its own approved mutation envelope. Keep all
existing freezes and gates in effect. Until publication is authorized, retain the
local candidate for review; rollback is nonpublication, not deletion of unpushed
work.


## Exercise the offline Debian status parser

The data-only option `--fixture-status-root ABSOLUTE_SYNTHETIC_ROOT` reads only
`dpkg-status` beneath a supplied synthetic root. It never executes that input or
queries the host package database. Use a nonsymlink root on verified disk-backed
scratch, never `/tmp`, `/dev/shm`, or `/run/user`. Absolute roots, ancestor
components, and the input must pass strict checks. Relative roots, dot components,
links, hard-linked input, FIFOs, directories as input, unreadable input and reader
errors are rejected. The reader uses directory descriptors, nofollow/nonblocking
opens, and identity/metadata comparisons before and after reading. Platforms
without the required primitives refuse. Concurrent changes invalidate the read;
these checks do not establish live package database completeness.

Only exact `example-agent` and `example-updater` names are evidence. These are
synthetic names, not production package selections. Aliases and names containing
those strings are not inferred. The parser requires Package, Architecture and
Status fields. Package names use at least two lowercase ASCII letters/digits or
`+.-`, starting with a letter/digit. Architecture uses lowercase ASCII
letters/digits and hyphens, starting with a letter/digit. Architecture is separate
from Package; distinct architecture records are allowed.

The format basis is Debian bookworm dpkg/dpkg-dev 1.21.22:
[deb822(5)](https://manpages.debian.org/bookworm/dpkg-dev/deb822.5.en.html),
[deb-control(5)](https://manpages.debian.org/bookworm/dpkg-dev/deb-control.5.en.html),
and the states, selections and flags in
[dpkg(1)](https://manpages.debian.org/bookworm/dpkg/dpkg.1.en.html).
This does not select a supported deployment release or OpenUEM artifact.

The accepted subset uses UTF-8 with LF lines and empty stanza separators. A final
newline or final separator is optional. CRLF, control characters except horizontal
tabs, whitespace-only lines, comments, orphan continuations and malformed fields
produce unknown. Field names are case-insensitive. Duplicate fields, empty values,
and folding Package, Architecture or Status produce unknown. Other field values
are opaque and may have continuation lines, including multiline Description;
indented Package text is never a new identity. Status has exactly three tokens,
separated only by ASCII spaces/tabs: selection, error flag, package state.
Unsupported tokens produce unknown. All eight documented package states, including
not-installed and residual/partial states, retain synthetic database evidence.
This evidence does not assert that files exist.

The parser bounds input to 1 MiB, each stanza to 64 KiB including field newlines
but excluding its empty separator, 4096 stanzas, and 128 fields per stanza.
Overflow produces unknown. Identified evidence can coexist with unknown, including
malformed later fields or records. Unparsed bytes beyond a bound cannot establish
absence. The JSON result has `schema: 1`, `scope: synthetic-offline`, independent
`package_evidence` and `unknown` booleans, and fixed reason codes. It prints no raw
input values. A well-formed empty or unrelated input yields only bounded-no-match
within those supplied bytes. Reader failures print a fixed refusal.

Every status-mode result exits `2`, including bounded-no-match. It never prints
`FIXTURE CLEAR` and never authorizes installation. The ordinary live refusal and
the trusted legacy fixture route retain their separate behavior.

Run the lightweight data-only tests without the legacy adapter suite:

```sh
TMPDIR=/var/src/_scratch TMP=/var/src/_scratch TEMP=/var/src/_scratch \
  sh scripts/test-linux-enrollment-preflight.sh --status-only
```

This mode runs in one Python process with supplied bytes, mocked race/error
outcomes, adapter tripwires, and fixture/sibling preservation snapshots. Its
comparison control detects a deliberate disposable canary change. It does not
prove whole-host isolation or production detection. OUEM-24/card598 remains
partial: complete approved package/layout evidence, production adapters,
runtime/autostart assessment and executable installation guidance remain open. All34 Windows,
Linux and MSP scope and gate425 remain in force. Card599 and downstream acceptance
are not completed by these tests.


## Exercise offline service and process metadata

These additional data-only options read fixed files under an absolute synthetic
root using the same bounded descriptor reader as status mode:

- `--fixture-systemd-root ABSOLUTE_SYNTHETIC_ROOT` reads `systemd-show` and
  `systemd-unit-files`.
- `--fixture-process-root ABSOLUTE_SYNTHETIC_ROOT` reads `process-metadata.json`.

The internal reader allows only those three filenames and `dpkg-status`; callers
cannot select another filename. All ancestor, nofollow, nonblocking, regular-file,
single-link, race/error, and descriptor-cleanup rules apply. Reader failures emit
only `REFUSE: offline metadata input unknown or rejected`. No input is executed.
No host systemd, package or process query is implemented. A reader failure refuses
the route; it does not claim a parsed result for an unreadable snapshot.

All metadata results exit `2`. JSON has exactly `schema: 1`,
`scope: synthetic-offline`, `service_evidence` or `process_evidence`, `unknown`,
and `reasons`. Reasons are fixed: `synthetic-service-record` or
`synthetic-process-record` when evidence exists, independently
`invalid-metadata-data` when unknown, and `bounded-no-match` only when neither
exists. No raw input is printed. No-match describes supplied bytes only. Evidence
can coexist with unknown and cannot be cancelled by another category's no-match.
Malformed total JSON is unknown, without claiming salvaged records. Valid records
in a parsed envelope can retain evidence when later records are malformed.

### Synthetic systemd envelope and subset

`systemd-show` is UTF-8 unique-key JSON with exactly `schema: 1`, integer `rc`,
string `stderr`, and `records`. Each record has exactly `requested` and `stdout`.
The requested identities must each occur exactly once:
`example-agent.service` and `example-updater.service`. These are the only synthetic
service identities. No production aliases, templates or instances are selected.

Each stdout is a separate LF `key=value` block with exactly the following keys,
in any order. Split at the first equals sign; a final newline is optional.

```text
Id=example-agent.service
Names=example-agent.service
LoadState=not-found
ActiveState=inactive
SubState=dead
UnitFileState=
FragmentPath=
SourcePath=
DropInPaths=
```

The second record uses `example-updater.service` in Id and Names. Id and the single
Names entry must match requested. Cross-identity Names entries retain conservative
evidence and mark unknown. Duplicate, missing, extra or malformed properties mark
unknown. Independently recognizable positive duplicate properties retain evidence.
Values must be printable ASCII without backslashes. Escaping, complex list
encoding, localization, ANSI and unsupported states are unknown. Nonempty path
properties retain evidence; the accepted subset permits a single absolute
`/synthetic/` path with no spaces for each, including DropInPaths. It does not
resolve that path or read its target.

Accepted LoadState values are `loaded`, `not-found`, `masked`, `error`,
`bad-setting`, `merged`, and `stub`. All except not-found retain evidence.
Accepted ActiveState values are `active`, `reloading`, `inactive`, `failed`,
`activating`, `deactivating`, `maintenance`, and `refreshing`. Accepted SubState
values are `dead`, `running`, `exited`, `failed`, `start`, `stop`, and
`auto-restart`. These conservative subsets are not the full systemd vocabulary.
A loaded inactive or failed service remains evidence. Recognized non-inactive
ActiveState values independently retain evidence. Inactive requires dead, failed
requires failed, and active requires running or exited in this subset. Not-found
with path, unit-file-state, non-dead substate or non-inactive evidence is
contradictory and unknown.

`systemd-unit-files` is a separate unique-key JSON object with exactly `schema: 1`,
integer `rc`, string `stderr` and string `stdout`. Its stdout uses a strict
no-header, no-footer two-column subset: unit name, one ASCII space, state, with LF
rows and an optional final newline. Empty stdout is a valid bounded empty list;
empty show output is unknown. Preset columns, tabs, repeated spaces, headers,
footers, duplicates and unsupported states are unknown. Names use ASCII letters,
digits, `_.@:-` and end in `.service`. Matching uses only the two exact identities.
Any matching row retains evidence even when its state or extra columns are
invalid. Recognized unit-file states are `enabled`, `enabled-runtime`, `linked`,
`linked-runtime`, `alias`, `masked`, `masked-runtime`, `static`, `disabled`,
`indirect`, `generated`, `transient`, and `bad`. UnitFileState in show accepts these
or an empty string. Disabled/masked/static/generated/transient rows remain
evidence even beside not-found show responses. Any nonzero rc, invalid rc type,
or nonempty stderr is unknown and cannot establish absence. Independently parsed
positive stdout or the other snapshot still retains evidence.

### Synthetic process envelope and subset

`process-metadata.json` is UTF-8 unique-key JSON with exactly `schema: 1`,
`visibility`, and a `records` list. Only `visibility: "supplied"` avoids an unknown
flag. It asserts no host enumeration completeness. Restricted, disappeared,
permission-denied, namespace-limited or incomplete observations remain unknown.
Each record has exactly these fields:

```json
{
  "pid": 7,
  "exe": {"outcome": "ok", "value": "/synthetic/bin/example-agent"},
  "comm": {"outcome": "ok", "value": "unrelated"},
  "stat_before": {"outcome": "ok", "value": "7 (unrelated) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 99"},
  "stat_after": {"outcome": "ok", "value": "7 (unrelated) S 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 99"}
}
```

PID must be an integer from 1 through 9999999999; duplicate PIDs are unknown.
Observations require exactly outcome and value. Only `outcome: "ok"` with a
bounded string is usable. Every failure outcome or malformed observation marks
unknown; other usable fields can independently retain evidence. No readlink,
PID enumeration, cmdline, environ or host stat operation is performed.

Exact `/synthetic/bin/example-agent` and `/synthetic/bin/example-updater` exe
values retain evidence. A terminal ` (deleted)` retains that evidence plus unknown
because the literal filename is ambiguous. Exe observations otherwise require an
absolute printable ASCII path without backslash. Prefix/suffix and basename
collisions are not executable-path evidence. Exact comm values `example-agent`
and `example-updater` retain conservative name evidence; comm can be spoofed or
truncated and is never binary identity proof. Supplied comm is at most 15 UTF-8
bytes and may contain spaces, parentheses or newlines, but not NUL.

Stat parsing recognizes PID, parenthesized comm, one state character from
`RSDZTWtXxKPI`, and exactly 19 unsigned decimal fields through starttime field 22.
PID has at most 10 digits and must be positive. Each suffix number has 1 through
20 digits. The structural closing delimiter is followed by the typed suffix;
comm is not split on whitespace. Extra stat fields, signed numbers, short,
ambiguous or unsupported layouts are unknown in this deliberately strict subset.
Before/after PID, comm and starttime must match each other and supplied PID/comm.
Mismatch retains independent exe/name evidence plus unknown. This bounded
consistency check cannot prove absence, binary identity or freedom from exec races.

### Bounds, schema references and verification limits

Accepted metadata JSON is at most 1 MiB aggregate per route, 4096 records/rows,
64 KiB per show block, row or serialized process record, 4096 UTF-8 bytes per
property/observation string, and JSON nesting depth 8. JSON numeric tokens have at
most 20 characters; floats, NaN, duplicate keys and unsupported schemas/types are
unknown. Overflow is unknown. The reader reads at most 1 MiB plus one overflow
byte per fixed file. For systemd, the parser spends one shared 1 MiB decode budget,
show first; an oversized category consumes no decode budget and a bounded sibling
can still retain evidence. Bytes outside a bound are not parsed or salvaged.
The JSON byte limit can be reached before 4096 fully populated process records.

The public format basis is [systemd 256 systemctl](https://www.freedesktop.org/software/systemd/man/256/systemctl.html) and
[Linux 6.1 proc documentation](https://www.kernel.org/doc/html/v6.1/filesystems/proc.html).
SHA-256 of the official HTML bytes fetched on 2026-11-30:

- systemctl 256, 193825 bytes:
  `de5437cde99a7f386840794b8119f1514610f64f778d46441b0ff201708d028b`.
- proc 6.1, 144320 bytes:
  `7c66b9f3683c75768f68e07db57a95ed4b62ab1dc74ea310732cba2f05ab97dc`.

These digests record the retrieved edition, not a supported production OS or
selected OpenUEM package. The JSON envelopes and strict subsets above are local
synthetic interfaces, not output attributed verbatim to systemctl or proc.

```sh
TMPDIR=/var/src/_scratch TMP=/var/src/_scratch TEMP=/var/src/_scratch \
  sh scripts/test-linux-enrollment-preflight.sh --metadata-only
```

This focused mode uses one Python process, handwritten raw expectations, I/O and
subprocess tripwires, reader failure/descriptor controls, fixture and independent
sibling preservation snapshots, a comparator sensitivity control, and live/invalid
argument ordering controls. It does not execute legacy adapters. These controls
prove the measured synthetic cases, not whole-host isolation or live detection.
Source implementation, fixture results, independent review, publication, hosted
CI and endpoint acceptance remain separate gates. Changed source requires two
independent R2 delta reviews at the final candidate head; prior R1 approvals cover
only their retained checkpoint. Card598 remains partial; card599 and card412
remain blocked. All34 and gates419/420/423/425 remain in force. No production
layout, installation, startup, permission, CA, schema or transport action is
provided or authorized by these offline interfaces.


## Reference package findings

Static inspection on 2026-11-30 examined one public reference artifact:
[openuem-agent 0.11.0 for amd64](https://apt.openuem.eu/pool/main/openuem-agent_0.11.0_amd64.deb).
Its measured size is 17,060,672 bytes. Its measured SHA256 is
`74e9913818bc807b7d924409de602c629de3bd8c12e2b108c41340d015bf10f8`.
The bytes match the advertised APT metadata. No repository signature, signing
identity, or source-to-build mapping was validated. This artifact is an inspected
reference, not an approved deployment selection. No package content was executed.

The bounded inspection enumerated all 19 tar members, including directories.
Both service units are under `data.tar.xz:./etc/systemd/system/`. Lines 5–9 of
`openuem-agent.service` and `openuem-agent-updater.service` configure `User=root`,
`Group=openuem-agent`, and direct starts of their corresponding binaries beneath
`/opt/openuem-agent/bin/`. These are complete packaged unit settings for this
digest. They do not establish effective runtime identity, local overrides,
credential access, or behavior of a different release or architecture.

The complete `control.tar.xz:./postinst` provides these source findings:

- Lines 68–81 request recursive ownership changes under `/etc/openuem-agent`
  and `/opt/openuem-agent`, plus certificate-tree permission changes. Archive
  ownership therefore does not establish post-install ownership or access.
- Lines 83–91 directly reload systemd, enable both agent services, and restart
  both services. No policy-aware startup helper or suppression check appears
  in the inspected maintainer scripts.
- Lines 96–100 request a Flathub remote addition and enable/start `atd` through
  `sudo systemctl`. Startup analysis must include these additional effects.

These statements describe script intent, not measured execution. A command may
fail before later statements run. A generic policy-helper assumption does not
prevent the direct starts shown here. Stopping services after package installation
also does not prevent earlier install-time startup. No startup-suppression method
has been verified for this reference artifact or its dependencies.

The complete control manifest has no dedicated `triggers` or `conffiles` member.
That observation does not exclude dependency triggers or other installed
components. Its debconf configuration includes a loop waiting for a nonempty
server answer, so unattended termination also needs selected-artifact validation.
The INI and enrollment paths are generated defaults, not credential payloads
shipped in this artifact. Configurable paths and historical layouts remain
outside this single-artifact manifest.

Keep installation stopped at the earlier gate. This evidence does not authorize
permission repair, root-only compatibility, service startup, or packaging changes.
Those outcomes need the selected artifact, dependency and override analysis,
approved design, and separately authorized acceptance. The live guard still
refuses before host inspection; offline parsers do not close these gaps.
