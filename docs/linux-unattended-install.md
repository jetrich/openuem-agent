# Prepare an unattended Debian or Ubuntu installation

This is a generic placeholder checklist for a fresh installation. It does not
approve a package, repository, endpoint, VM, or enrollment layout. **Stop before
installation:** this candidate has no approved production layout contract or
maintainer-script autostart assessment. It supplies a read-only refusal guard and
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
partial: systemd/process parsers, complete approved layout, runtime/autostart
assessment and executable installation guidance remain open. All34 Windows,
Linux and MSP scope and gate425 remain in force. Card599 and downstream acceptance
are not completed by these tests.
