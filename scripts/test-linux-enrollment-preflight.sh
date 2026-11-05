#!/bin/sh
# Fake adapters and isolated filesystem only. Never probes host enrollment state.
set -eu
export TMPDIR=/var/src/_scratch TMP=/var/src/_scratch TEMP=/var/src/_scratch
[ -d "$TMPDIR" ] && [ -w "$TMPDIR" ] || exit 2
[ "$(findmnt -T "$TMPDIR" -no FSTYPE)" = ext4 ] || exit 2
scratch=$(mktemp -d)
trap 'rm -r -- "$scratch"' EXIT HUP INT TERM
command -v python3 >/dev/null 2>&1 || { echo 'REFUSE: python3 required' >&2; exit 2; }
python3 -B - "$scratch" "$(dirname "$0")/linux-enrollment-preflight.sh" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

base, guard = Path(sys.argv[1]), Path(sys.argv[2]).resolve()
units = ['example-agent.service', 'example-updater.service']
clean = {
    'load': {u: 'not-found' for u in units},
    'unit-files': [], 'packages': [], 'executables': [], 'processes': [],
}
paths = ['install/example-agent', 'config/example-agent',
         'bin/example-agent', 'bin/example-updater',
         'units/example-agent.service', 'units/example-updater.service']
count = 0
trapdir = base / 'traps'; trapdir.mkdir()
sentinel = base / 'host-adapter-sentinel'; sentinel.write_text('untouched')
for tool in ['systemctl', 'dpkg-query', 'apt', 'apt-get', 'ps', 'pgrep', 'sudo', 'chmod', 'chown']:
    p = trapdir / tool
    p.write_text('#!/bin/sh\nprintf touched >> "' + str(sentinel) + '"\nexit 99\n')
    p.chmod(0o700)
(trapdir / 'python3').symlink_to(sys.executable)
fixture_env = {**os.environ, 'PATH': str(trapdir)}

def snapshot(root, readers):
    result = {}
    for p in [root, *root.rglob('*')]:
        s = p.lstat()
        data = (os.readlink(p) if stat.S_ISLNK(s.st_mode) else
                hashlib.sha256(os.pread(readers[p], s.st_size, 0) if p in readers
                               else p.read_bytes()).hexdigest() if stat.S_ISREG(s.st_mode) else None)
        result[str(p.relative_to(root))] = (s.st_mode, s.st_uid, s.st_gid,
                                            s.st_nlink, s.st_mtime_ns, s.st_ctime_ns, data)
    return result

def case(name, expected=2, category=None, value=None, rc=0, stderr='', setup=None, raw=None):
    global count
    root = base / str(count)
    root.mkdir()
    (root / 'adapters').mkdir()
    for d in ['install', 'config', 'bin', 'units']:
        (root / d).mkdir()
    (root / 'sentinel').write_text('untouched\n')
    responses = {k: {'stdout': json.dumps({'schema': 1, 'complete': True, 'records': v}),
                     'rc': 0, 'stderr': ''} for k, v in clean.items()}
    if category:
        responses[category] = {'stdout': raw if raw is not None else json.dumps(
            {'schema': 1, 'complete': True, 'records': value}), 'rc': rc, 'stderr': stderr}
    (root / 'responses.json').write_text(json.dumps(responses))
    (root / 'adapters/query.py').write_text('''import json, pathlib, sys
r = json.loads((pathlib.Path(__file__).parent.parent / 'responses.json').read_text())[sys.argv[1]]
sys.stdout.write(r['stdout'])
sys.stderr.write(r['stderr'])
sys.exit(r['rc'])
''')
    # Keep read-only descriptors so unreadable-mode fixtures can still have
    # their bytes compared without changing permissions or needing root.
    readers = {p: os.open(p, os.O_RDONLY) for p in root.rglob('*') if p.is_file()}
    if setup:
        setup(root)
    before = snapshot(root, readers)
    result = subprocess.run(['/bin/sh', str(guard), '--fixture-root', str(root)],
                            capture_output=True, text=True, timeout=15, env=fixture_env)
    after = snapshot(root, readers)
    for fd in readers.values():
        os.close(fd)
    assert before == after, f'{name}: filesystem mutated'
    assert sentinel.read_text() == 'untouched', f'{name}: host adapter invoked'
    assert result.returncode == expected, (name, result.returncode, result.stdout, result.stderr)
    assert ('FIXTURE CLEAR' in result.stdout) == (expected == 0), (name, result.stdout)
    count += 1

assert guard.is_file(), 'read-only preflight guard has not been implemented'
case('complete absence', 0)
for unit in units:
    for state in ['loaded', 'masked', 'disabled', 'failed', 'inactive', 'unknown', '']:
        states = dict(clean['load']); states[unit] = state
        case(f'{unit} {state}', category='load', value=states)
    for state in ['masked', 'disabled', 'enabled', 'static', 'generated']:
        case(f'unit-file {unit} {state}', category='unit-files', value=[{'unit': unit, 'state': state}])
for status in ['installed', 'half-installed', 'unpacked', 'half-configured',
               'triggers-awaited', 'triggers-pending', 'config-files', 'not-installed', 'unknown']:
    for package in ['example-agent', 'example-updater']:
        case(f'package {package} {status}', category='packages', value=[{'package': package, 'status': status}])
for kind in ['executables', 'processes']:
    for item in ['example-agent', 'example-updater', 'unknown']:
        case(kind + item, category=kind, value=[item])
for category in clean:
    for raw in ['', 'garbage', '{}', '[]', 'null',
                '{"schema":1,"complete":false,"records":[]}',
                '{"schema":2,"complete":true,"records":[]}',
                '{"schema":1,"complete":true,"records":[],"extra":0}',
                '{"schema":1,"complete":true,"records":null}',
                '{"schema":1,"schema":1,"complete":true,"records":[]}']:
        case(category + ' malformed', category=category, raw=raw)
    case(category + ' error with absence', category=category, value=clean[category], rc=1)
    case(category + ' warning with absence', category=category, value=clean[category], stderr='warning')
case('missing load identity', category='load', value={units[0]: 'not-found'})
for path in paths:
    case('existing file ' + path, setup=lambda r, p=path: (r / p).write_text('old'))
    case('existing directory ' + path, setup=lambda r, p=path: (r / p).mkdir())
    case('dangling link ' + path, setup=lambda r, p=path: (r / p).symlink_to('missing'))
    case('loop link ' + path, setup=lambda r, p=path: (r / p).symlink_to(Path(p).name))
for parent in ['install', 'config', 'bin', 'units']:
    case('inaccessible ancestor ' + parent, setup=lambda r, p=parent: (r / p).chmod(0))
    def link_parent(r, p=parent):
        (r / p).rmdir(); (r / p).symlink_to('../outside')
    case('symlink ancestor ' + parent, setup=link_parent)
    def file_parent(r, p=parent):
        (r / p).rmdir(); (r / p).write_text('not a directory')
    case('invalid ancestor ' + parent, setup=file_parent)
case('missing adapter', setup=lambda r: (r / 'adapters/query.py').unlink())
case('symlink adapter', setup=lambda r: ((r / 'adapters/query.py').unlink(),
                                       (r / 'adapters/query.py').symlink_to('../missing')))
case('adapter failure', setup=lambda r: (r / 'adapters/query.py').write_text('raise OSError("unknown query error")'))
case('adapter timeout', setup=lambda r: (r / 'adapters/query.py').write_text('import time; time.sleep(5)'))
case('adapter invalid encoding', setup=lambda r: (r / 'adapters/query.py').write_text('import sys; sys.stdout.buffer.write(bytes([255]))'))
case('unreadable adapter', setup=lambda r: (r / 'adapters/query.py').chmod(0))
case('missing ancestor', setup=lambda r: (r / 'install').rmdir())
case('fifo evidence', setup=lambda r: os.mkfifo(r / 'bin/example-updater'))
# Live mode must refuse without invoking any service/package/process tool.
for args in [[], ['--unknown'], ['--fixture-root', '/'], ['--fixture-root']]:
    result = subprocess.run(['/bin/sh', str(guard), *args], env={**os.environ, 'PATH': str(trapdir)},
                            capture_output=True, text=True)
    assert result.returncode == 2, (args, result)
    assert sentinel.read_text() == 'untouched'
# Exercise missing-tool refusal independently.
(trapdir / 'python3').unlink()
result = subprocess.run(['/bin/sh', str(guard)], env=fixture_env, capture_output=True, text=True)
assert result.returncode == 2 and 'python3' in result.stderr, result
(trapdir / 'python3').symlink_to(sys.executable)
# Exercise live refusal with Python present too.
result = subprocess.run(['/bin/sh', str(guard)], env={**os.environ, 'PATH': str(trapdir)},
                        capture_output=True, text=True)
assert result.returncode == 2 and 'layout' in result.stderr.lower(), result
assert sentinel.read_text() == 'untouched'
print(f'PASS: {count} isolated cases, preservation snapshots every case; live/missing-tool refusals; no host adapters')
PY
