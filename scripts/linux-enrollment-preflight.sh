#!/bin/sh
# Read-only refusal guard. No production package layout has been approved.
set -eu
command -v python3 >/dev/null 2>&1 || { echo 'REFUSE: python3 is required' >&2; exit 2; }
exec python3 -I -B - "$@" <<'PY'
import json
import os
import re
from pathlib import Path
import stat
import subprocess
import sys


def refuse(reason):
    print('REFUSE: ' + reason, file=sys.stderr)
    sys.exit(2)


def directory(path):
    s = path.lstat()
    # Conservative even under elevated execution. Never repair permissions.
    if not stat.S_ISDIR(s.st_mode) or s.st_mode & 0o500 != 0o500:
        refuse('uninspectable or symlink directory')


def ancestors(path):
    for parent in reversed(path.parents):
        directory(parent)


def regular(path):
    ancestors(path)
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_mode & 0o400 != 0o400:
        refuse('missing, linked, or unreadable fixture adapter')


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate response key')
        result[key] = value
    return result


def query(root, category):
    # Only an explicitly selected synthetic fixture uses this adapter. There is
    # deliberately no PATH lookup or fallback to systemctl/dpkg-query/ps.
    adapter = root / 'adapters/query.py'
    regular(adapter)
    result = subprocess.run([sys.executable, '-I', '-B', str(adapter), category],
                            capture_output=True, text=True, timeout=3,
                            cwd=root, env={'LC_ALL': 'C'})
    if result.returncode != 0 or result.stderr:
        refuse('fixture query failed or warned: ' + category)
    data = json.loads(result.stdout, object_pairs_hook=unique)
    if (type(data) is not dict or set(data) != {'schema', 'complete', 'records'}
            or type(data['schema']) is not int or data['schema'] != 1
            or data['complete'] is not True):
        refuse('incomplete or unsupported fixture query: ' + category)
    records = data['records']
    if category == 'load':
        if records != {'example-agent.service': 'not-found',
                       'example-updater.service': 'not-found'}:
            refuse('service evidence or unknown load response')
    elif type(records) is not list or records:
        # Any record is evidence, including residual/partial packages, disabled
        # unit files, stopped executables, or an updater with no agent.
        refuse('existing evidence or malformed records: ' + category)


def absent(root, relative):
    path = root / relative
    ancestors(path)
    try:
        path.lstat()  # includes dangling links; never follows a target link
    except FileNotFoundError:
        return  # Ancestors were individually inspected, so ENOENT is bounded.
    refuse('existing fixture install/config/executable/unit path')


STATUS_BYTES = 1048576
STATUS_RECORD_BYTES = 65536
STATUS_RECORDS = 4096
STATUS_FIELDS = 128


def parse_status(raw):
    """Pure bounded bytes parser; evidence and uncertainty are independent.

    This intentionally supports a strict subset of Debian status syntax, not
    production absence detection. No filesystem, environment or query access.
    """
    evidence = False
    unknown = False
    limited = len(raw) > STATUS_BYTES
    raw = raw[:STATUS_BYTES]
    records = 0
    fields = {}
    previous = None
    size = 0
    field_count = 0
    active = False
    states = {'not-installed', 'config-files', 'half-installed', 'unpacked',
              'half-configured', 'triggers-awaited', 'triggers-pending', 'installed'}

    def finish():
        if not {'package', 'architecture', 'status'} <= fields.keys():
            return False
        package = fields['package']
        arch = fields['architecture']
        tokens = re.split(r'[ \t]+', fields['status'])
        return (re.fullmatch(r'[a-z0-9][a-z0-9+.-]+', package) is not None
                and re.fullmatch(r'[a-z0-9][a-z0-9-]*', arch) is not None
                and len(tokens) == 3
                and tokens[0] in {'unknown', 'install', 'hold', 'deinstall', 'purge'}
                and tokens[1] in {'ok', 'reinstreq'} and tokens[2] in states)

    lines = raw.split(b'\n')
    for index, line in enumerate(lines):
        if not line:
            if active:
                unknown |= not finish()
                records += 1
                fields, previous, size, field_count, active = {}, None, 0, 0, False
            continue
        if records >= STATUS_RECORDS:
            limited = True
            break
        active = True
        size += len(line) + (index < len(lines) - 1)
        if size > STATUS_RECORD_BYTES:
            limited = True
            # Continue only to stanza boundary; never interpret oversized bytes.
            continue
        if any(c < 32 and c != 9 or c == 127 for c in line):
            unknown = True
        try:
            text = line.decode('utf-8').removesuffix('\r')
        except UnicodeError:
            unknown = True
            previous = None
            continue
        if any(ord(c) < 32 and c != '\t' or 127 <= ord(c) < 160 for c in text):
            unknown = True
        if text.startswith((' ', '\t')):
            if previous is None or previous in {'package', 'architecture', 'status'} or not text.strip(' \t'):
                unknown = True
            continue
        if ':' not in text:
            unknown = True
            previous = None
            continue
        key, value = text.split(':', 1)
        value = value.strip(' \t')
        if (not key or key[0] in '#-' or
                any(ord(c) < 33 or ord(c) > 126 or c == ':' for c in key)):
            unknown = True
            previous = None
            continue
        key = key.lower()
        previous = key
        field_count += 1
        # Positive identity survives duplicate/invalid fields; never last-wins.
        if key == 'package' and value in {'example-agent', 'example-updater'}:
            evidence = True
        if field_count > STATUS_FIELDS:
            limited = True
            continue
        if key in fields or not value:
            unknown = True
            continue
        fields[key] = value
    if active:
        unknown |= not finish()
    unknown |= limited
    reasons = []
    if evidence:
        reasons.append('synthetic-package-record')
    if unknown:
        reasons.append('status-limit' if limited else 'invalid-status-data')
    if not evidence and not unknown:
        reasons.append('bounded-no-match')
    return {'schema': 1, 'scope': 'synthetic-offline', 'package_evidence': evidence,
            'unknown': bool(unknown), 'reasons': reasons}


def read_fixed(root_text, filename):
    """Read only an internal allowlist of fixed data files through pinned, nofollow directory fds.

    Nonblocking open prevents a raced FIFO from blocking. Every opened object
    must match its pre-open identity and still match its parent entry after the
    read. Metadata changes invalidate the snapshot; this is not host clearance.
    """
    if filename not in {'dpkg-status', 'systemd-show', 'systemd-unit-files', 'process-metadata.json'}:
        raise ValueError('unsupported filename')
    required = ('O_NOFOLLOW', 'O_NONBLOCK', 'O_DIRECTORY')
    if (not all(hasattr(os, name) for name in required)
            or os.open not in os.supports_dir_fd or os.stat not in os.supports_dir_fd
            or os.stat not in os.supports_follow_symlinks):
        raise ValueError('unsupported reader')
    parts = root_text.split('/')
    if (not root_text.startswith('/') or root_text.startswith('//')
            or any(p in {'', '.', '..'} for p in parts[1:])
            or root_text == '/' or root_text == '/tmp' or root_text.startswith('/tmp/')
            or root_text == '/dev/shm' or root_text.startswith('/dev/shm/')
            or root_text == '/run/user' or root_text.startswith('/run/user/')):
        raise ValueError('invalid root')
    descriptors = []
    edges = []

    def identity(s):
        return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid,
                s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)

    try:
        parent = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        descriptors.append(parent)
        for name in [*parts[1:], filename]:
            is_file = len(edges) == len(parts) - 1
            before = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if is_file:
                if not stat.S_ISREG(before.st_mode) or before.st_mode & 0o400 == 0 or before.st_nlink != 1:
                    raise ValueError('invalid input file')
            elif not stat.S_ISDIR(before.st_mode) or before.st_mode & 0o500 != 0o500:
                raise ValueError('invalid input directory')
            flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
            if not is_file:
                flags |= os.O_DIRECTORY
            fd = os.open(name, flags, dir_fd=parent)
            descriptors.append(fd)
            opened = os.fstat(fd)
            if identity(before) != identity(opened):
                raise ValueError('input changed during open')
            edges.append((parent, name, fd, identity(opened)))
            parent = fd
        chunks = []
        remaining = STATUS_BYTES + 1
        while remaining:
            chunk = os.read(parent, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        for directory_fd, name, fd, saved in reversed(edges):
            if (identity(os.fstat(fd)) != saved or
                    identity(os.stat(name, dir_fd=directory_fd, follow_symlinks=False)) != saved):
                raise ValueError('input changed during read')
        return b''.join(chunks)
    finally:
        for fd in reversed(descriptors):
            os.close(fd)


def read_status(root_text):
    return read_fixed(root_text, 'dpkg-status')


# These identities are synthetic only. No templates or production aliases inferred.
SYNTHETIC_UNITS = {'example-agent.service', 'example-updater.service'}
SYNTHETIC_EXES = {'/synthetic/bin/example-agent', '/synthetic/bin/example-updater'}
SYNTHETIC_COMMS = {'example-agent', 'example-updater'}


def metadata_result(kind, evidence, unknown):
    reasons = []
    if evidence:
        reasons.append('synthetic-' + ('service' if kind == 'service' else 'process') + '-record')
    if unknown:
        reasons.append('invalid-metadata-data')
    if not evidence and not unknown:
        reasons.append('bounded-no-match')
    return {'schema': 1, 'scope': 'synthetic-offline', kind + '_evidence': bool(evidence),
            'unknown': bool(unknown), 'reasons': reasons}


def metadata_json(raw):
    """Bound before decoding; reject duplicate keys, constants and deep nesting."""
    if len(raw) > STATUS_BYTES:
        raise ValueError('metadata limit')
    depth, quoted, escaped = 0, False, False
    for c in raw:
        if quoted:
            if escaped:
                escaped = False
            elif c == 92:
                escaped = True
            elif c == 34:
                quoted = False
        elif c == 34:
            quoted = True
        elif c in (91, 123):
            depth += 1
            if depth > 8:
                raise ValueError('metadata depth')
        elif c in (93, 125):
            depth -= 1
    def integer(text):
        if len(text) > 20:
            raise ValueError('numeric width')
        return int(text)
    def unsupported(text):
        raise ValueError('unsupported number')
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique,
                      parse_int=integer, parse_float=unsupported, parse_constant=unsupported)


def envelope(raw, fields):
    data = metadata_json(raw)
    if type(data) is not dict or set(data) != fields or type(data['schema']) is not int or data['schema'] != 1:
        raise ValueError('unsupported envelope')
    return data


def plain(text, limit=4096):
    return (type(text) is str and len(text) <= limit
            and all(32 <= ord(c) <= 126 for c in text) and '\\' not in text)


def parse_systemd(show_raw, files_raw):
    """Pure systemd 256 machine-format subset in synthetic query envelopes."""
    evidence, unknown = False, False
    if len(show_raw) + len(files_raw) > STATUS_BYTES:
        # Spend a shared budget, show first. An oversized category consumes no
        # parsing budget; a bounded independent sibling can retain evidence.
        unknown = True
        remaining = STATUS_BYTES
        if len(show_raw) <= remaining:
            remaining -= len(show_raw)
        else:
            show_raw = b''
        if len(files_raw) > remaining:
            files_raw = b''
    states = {'enabled', 'enabled-runtime', 'linked', 'linked-runtime', 'alias',
              'masked', 'masked-runtime', 'static', 'disabled', 'indirect',
              'generated', 'transient', 'bad'}
    keys = {'Id', 'Names', 'LoadState', 'ActiveState', 'SubState', 'UnitFileState',
            'FragmentPath', 'SourcePath', 'DropInPaths'}
    try:
        data = envelope(show_raw, {'schema', 'rc', 'stderr', 'records'})
        unknown |= type(data['rc']) is not int or data['rc'] != 0 or data['stderr'] != ''
        records = data['records']
        if type(records) is not list:
            raise ValueError('records')
        unknown |= len(records) > STATUS_RECORDS
        seen = set()
        for record in records[:STATUS_RECORDS]:
            if (type(record) is not dict or set(record) != {'requested', 'stdout'}
                    or type(record['requested']) is not str or record['requested'] not in SYNTHETIC_UNITS
                    or type(record['stdout']) is not str):
                unknown = True
                continue
            requested, text = record['requested'], record['stdout']
            unknown |= requested in seen
            seen.add(requested)
            # Count malformed surrogates without aborting later fields/records.
            # plain() still rejects every non-ASCII property value.
            if len(text.encode('utf-8', errors='surrogatepass')) > STATUS_RECORD_BYTES:
                unknown = True
                continue
            props = {}
            for line in text.removesuffix('\n').split('\n'):
                if '=' not in line:
                    unknown = True
                    continue
                key, value = line.split('=', 1)
                # Retain independently recognizable positive fields even when
                # duplicates or other identity fields make the block unknown.
                if plain(value) and (
                        key == 'LoadState' and value in {'loaded', 'masked', 'error', 'bad-setting', 'merged', 'stub'}
                        or key == 'ActiveState' and value in {'active', 'reloading', 'failed', 'activating', 'deactivating', 'maintenance', 'refreshing'}
                        or key == 'UnitFileState' and value in states
                        or key in {'FragmentPath', 'SourcePath', 'DropInPaths'} and bool(value)
                        or key == 'Names' and any(n in SYNTHETIC_UNITS and n != requested for n in value.split(' '))):
                    evidence = True
                if key in props or key not in keys or not plain(value):
                    unknown = True
                    continue
                props[key] = value
            unknown |= set(props) != keys
            ident = props.get('Id')
            names = props.get('Names', '').split(' ')
            matching = ident in SYNTHETIC_UNITS or any(n in SYNTHETIC_UNITS for n in names)
            # Identity alone accompanies a valid not-found response. Other
            # aliases or path/state evidence remain positive even in conflict.
            path_evidence = any(props.get(k) for k in ['FragmentPath', 'SourcePath', 'DropInPaths'])
            load = props.get('LoadState')
            unit_state = props.get('UnitFileState')
            active = props.get('ActiveState')
            if matching and (load in {'loaded', 'masked', 'error', 'bad-setting', 'merged', 'stub'}
                             or unit_state in states or path_evidence
                             or any(n in SYNTHETIC_UNITS and n != requested for n in names)):
                evidence = True
            unknown |= (ident != requested or names != [requested]
                        or load not in {'loaded', 'not-found', 'masked', 'error', 'bad-setting', 'merged', 'stub'}
                        or active not in {'active', 'reloading', 'inactive', 'failed', 'activating', 'deactivating', 'maintenance', 'refreshing'}
                        or props.get('SubState') not in {'dead', 'running', 'exited', 'failed', 'start', 'stop', 'auto-restart'}
                        or unit_state not in states | {''})
            for key in ['FragmentPath', 'SourcePath', 'DropInPaths']:
                value = props.get(key, '')
                unknown |= bool(value) and (not value.startswith('/synthetic/') or ' ' in value)
            sub = props.get('SubState')
            if ((active == 'inactive' and sub != 'dead')
                    or (active == 'failed' and sub != 'failed')
                    or (active == 'active' and sub not in {'running', 'exited'})):
                unknown = True
            if load == 'not-found' and (path_evidence or unit_state or active != 'inactive' or sub != 'dead'):
                unknown = True
        unknown |= seen != SYNTHETIC_UNITS
    except (ValueError, UnicodeError, RecursionError):
        unknown = True
    try:
        data = envelope(files_raw, {'schema', 'rc', 'stderr', 'stdout'})
        unknown |= type(data['rc']) is not int or data['rc'] != 0 or data['stderr'] != ''
        text = data['stdout']
        if type(text) is not str:
            raise ValueError('rows')
        rows = text.removesuffix('\n').split('\n') if text else []
        seen = set()
        unknown |= len(rows) > STATUS_RECORDS
        for row in rows[:STATUS_RECORDS]:
            if len(row.encode('utf-8', errors='surrogatepass')) > STATUS_RECORD_BYTES:
                unknown = True
                continue
            columns = row.split(' ')
            if columns[0] in SYNTHETIC_UNITS:
                evidence = True
            if (not plain(row, STATUS_RECORD_BYTES) or len(columns) != 2
                    or re.fullmatch(r'[A-Za-z0-9_.@:-]+\.service', columns[0]) is None
                    or columns[1] not in states or columns[0] in seen):
                unknown = True
            seen.add(columns[0])
    except (ValueError, UnicodeError, RecursionError):
        unknown = True
    return metadata_result('service', evidence, unknown)


def parse_stat(text):
    """Parse exactly fields 1..22, locating comm by its closing delimiter.

    comm may contain spaces, parentheses or newlines; numeric suffix cannot.
    Extra stat fields are unsupported in this synthetic subset.
    """
    if type(text) is not str or len(text.encode('utf-8')) > 4096 or '\x00' in text:
        raise ValueError('stat text')
    match = re.fullmatch(r'([1-9][0-9]{0,9}) \((.*)\) ([RSDZTWtXxKPI]) ((?:[0-9]{1,20} ){18}[0-9]{1,20})', text, re.DOTALL)
    if match is None:
        raise ValueError('stat layout')
    return int(match[1]), match[2], int(match[4].rsplit(' ', 1)[1])


def parse_process(raw):
    """Pure strict supplied metadata. Never enumerates or reads host processes."""
    evidence, unknown = False, False
    try:
        data = envelope(raw, {'schema', 'visibility', 'records'})
        unknown |= data['visibility'] != 'supplied'
        records = data['records']
        if type(records) is not list:
            raise ValueError('records')
        unknown |= len(records) > STATUS_RECORDS
        seen = set()
        for record in records[:STATUS_RECORDS]:
            if type(record) is not dict or set(record) != {'pid', 'exe', 'comm', 'stat_before', 'stat_after'}:
                unknown = True
                continue
            if len(json.dumps(record).encode('utf-8')) > STATUS_RECORD_BYTES:
                unknown = True
                continue
            pid = record['pid']
            if type(pid) is not int or not 1 <= pid <= 9999999999:
                unknown = True
            else:
                unknown |= pid in seen
                seen.add(pid)
            values = {}
            for key in ['exe', 'comm', 'stat_before', 'stat_after']:
                observation = record[key]
                if (type(observation) is not dict or set(observation) != {'outcome', 'value'}
                        or observation['outcome'] != 'ok' or type(observation['value']) is not str
                        or any(0xd800 <= ord(c) <= 0xdfff for c in observation['value'])
                        or len(observation['value'].encode('utf-8')) > 4096 or '\x00' in observation['value']):
                    unknown = True
                    continue
                values[key] = observation['value']
            exe = values.get('exe', '')
            if 'exe' in values and (not plain(exe) or not exe.startswith('/')):
                unknown = True
            if exe in SYNTHETIC_EXES:
                evidence = True
            if exe.endswith(' (deleted)') and exe[:-10] in SYNTHETIC_EXES:
                evidence, unknown = True, True
            if values.get('comm') in SYNTHETIC_COMMS:
                evidence = True  # Conservative name evidence, never binary proof.
            if 'comm' in values and len(values['comm'].encode('utf-8')) > 15:
                unknown = True
            try:
                before = parse_stat(values.get('stat_before'))
                after = parse_stat(values.get('stat_after'))
                unknown |= before != after or before[0] != pid or before[1] != values.get('comm')
            except (ValueError, UnicodeError):
                unknown = True
    except (ValueError, UnicodeError, RecursionError):
        unknown = True
    return metadata_result('process', evidence, unknown)



try:
    if len(sys.argv) == 1:
        refuse('no approved production Debian/Ubuntu layout contract; STOP before host inspection')
    if len(sys.argv) == 3 and sys.argv[1] in {'--fixture-systemd-root', '--fixture-process-root'}:
        try:
            if sys.argv[1] == '--fixture-systemd-root':
                result = parse_systemd(read_fixed(sys.argv[2], 'systemd-show'),
                                       read_fixed(sys.argv[2], 'systemd-unit-files'))
            else:
                result = parse_process(read_fixed(sys.argv[2], 'process-metadata.json'))
        except (OSError, ValueError, UnicodeError, NotImplementedError):
            refuse('offline metadata input unknown or rejected')
        print(json.dumps(result, sort_keys=True))
        sys.exit(2)
    if len(sys.argv) == 3 and sys.argv[1] == '--fixture-status-root':
        try:
            result = parse_status(read_status(sys.argv[2]))
        except (OSError, ValueError, UnicodeError, NotImplementedError):
            refuse('offline status input unknown or rejected')
        print(json.dumps(result, sort_keys=True))
        sys.exit(2)
    if len(sys.argv) != 3 or sys.argv[1] != '--fixture-root':
        refuse('usage: sh scripts/linux-enrollment-preflight.sh [--fixture-root ABSOLUTE_SYNTHETIC_ROOT]')
    root = Path(sys.argv[2])
    if not root.is_absolute() or '..' in root.parts or root == Path('/'):
        refuse('invalid isolated fixture root')
    ancestors(root)
    directory(root)
    for category in ['load', 'unit-files', 'packages', 'executables', 'processes']:
        query(root, category)
    for relative in ['install/example-agent', 'config/example-agent',
                     'bin/example-agent', 'bin/example-updater',
                     'units/example-agent.service', 'units/example-updater.service']:
        absent(root, relative)
    print('FIXTURE CLEAR: synthetic contract only; no host clearance or installation authorization')
except (OSError, ValueError, UnicodeError, subprocess.SubprocessError) as error:
    # Do not print adapter output, paths, or exception text which may contain secrets.
    refuse('inspection unknown or failed (' + type(error).__name__ + ')')
PY
