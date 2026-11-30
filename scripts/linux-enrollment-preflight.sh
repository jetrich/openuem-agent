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


def read_status(root_text):
    """Read only fixed dpkg-status through pinned, nofollow directory fds.

    Nonblocking open prevents a raced FIFO from blocking. Every opened object
    must match its pre-open identity and still match its parent entry after the
    read. Metadata changes invalidate the snapshot; this is not host clearance.
    """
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
        for name in [*parts[1:], 'dpkg-status']:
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


try:
    if len(sys.argv) == 1:
        refuse('no approved production Debian/Ubuntu layout contract; STOP before host inspection')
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
