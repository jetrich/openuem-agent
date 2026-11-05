#!/bin/sh
# Read-only refusal guard. No production package layout has been approved.
set -eu
command -v python3 >/dev/null 2>&1 || { echo 'REFUSE: python3 is required' >&2; exit 2; }
exec python3 -I -B - "$@" <<'PY'
import json
import os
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


try:
    if len(sys.argv) == 1:
        refuse('no approved production Debian/Ubuntu layout contract; STOP before host inspection')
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
