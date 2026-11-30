#!/bin/sh
# Fake adapters and isolated filesystem only. Never probes host enrollment state.
set -eu
export TMPDIR=/var/src/_scratch TMP=/var/src/_scratch TEMP=/var/src/_scratch
[ -d "$TMPDIR" ] && [ -w "$TMPDIR" ] || exit 2
[ "$(findmnt -T "$TMPDIR" -no FSTYPE)" = ext4 ] || exit 2
scratch=$(mktemp -d)
trap 'rm -r -- "$scratch"' EXIT HUP INT TERM
command -v python3 >/dev/null 2>&1 || { echo 'REFUSE: python3 required' >&2; exit 2; }
python3 -B - "$scratch" "$(dirname "$0")/linux-enrollment-preflight.sh" "$@" <<'PY'
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

base, guard = Path(sys.argv[1]), Path(sys.argv[2]).resolve()
# The focused mode executes the embedded guard in this one Python process.
# It never starts executable fixtures or runs the legacy suite.
if len(sys.argv) == 4 and sys.argv[3] == '--status-only':
    import contextlib
    import io
    from unittest.mock import patch

    source = guard.read_text().split("<<'PY'\n", 1)[1].rsplit('\nPY', 1)[0]
    code = compile(source, str(guard), 'exec')
    ns = {}
    exec(compile(source.split('\ntry:\n', 1)[0], str(guard), 'exec'), ns)
    assert 'parse_status' in ns, 'missing offline Debian status parser'
    parse = ns['parse_status']
    checked = 0

    def record(package='example-agent', state='installed', arch='amd64', selection='install', flag='ok'):
        return f'Package: {package}\nArchitecture: {arch}\nStatus: {selection} {flag} {state}\n'.encode()

    def check(data, evidence, unknown):
        global checked
        # No I/O authority is needed by the pure bytes parser.
        def denied(*a, **k):
            raise AssertionError('unexpected parser I/O')
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch('builtins.open', denied))
            stack.enter_context(patch.object(subprocess, 'run', denied))
            for name in ['open', 'stat', 'lstat', 'read', 'write', 'listdir', 'scandir',
                         'unlink', 'rename', 'chmod', 'chown', 'getenv', 'putenv']:
                stack.enter_context(patch.object(os, name, denied))
            result = parse(data)
        assert result['package_evidence'] is evidence and result['unknown'] is unknown, (checked, result)
        assert set(result) == {'schema', 'scope', 'package_evidence', 'unknown', 'reasons'}
        assert result['schema'] == 1 and result['scope'] == 'synthetic-offline'
        assert set(result['reasons']) <= {'synthetic-package-record', 'invalid-status-data',
                                         'status-limit', 'bounded-no-match'}
        checked += 1

    check(b'', False, False)
    states = ['not-installed', 'config-files', 'half-installed', 'unpacked',
              'half-configured', 'triggers-awaited', 'triggers-pending', 'installed']
    for package in ['example-agent', 'example-updater']:
        for state in states:
            check(record(package, state), True, False)
    for selection in ['install', 'hold', 'deinstall', 'purge', 'unknown']:
        for flag in ['ok', 'reinstreq']:
            check(record(selection=selection, flag=flag), True, False)
    for name in ['unrelated', 'example-agent-old', 'old-example-agent', 'example-updater2', 'legacy-agent']:
        check(record(name), False, False)
    check(record() + b'\n' + record(arch='arm64'), True, False)
    check(record().replace(b'Package:', b'pAcKaGe:').replace(b'Status:', b'sTATUS:'), True, False)
    check(record() + b'Description: caf\xc3\xa9: text\n Package: example-updater\n .\n more\n', True, False)
    check(record('unrelated') + b'Description: text\n Package: example-agent\n', False, False)
    check(record().rstrip(b'\n'), True, False)
    check(record() + b'\n\n', True, False)
    for field in [b'Package', b'Architecture', b'Status']:
        check(record() + field + b': other\n', True, True)
        lines = record().splitlines(keepends=True)
        folded = b''.join(line + (b' folded\n' if line.startswith(field + b':') else b'') for line in lines)
        check(folded, True, True)
        check(b'\n'.join(x for x in record().split(b'\n') if not x.startswith(field + b':')), field != b'Package', True)
    for bad in [b'bad line\n', b' orphan\n', b'#comment\n', b'Bad field: x\n', b'-Bad: x\n',
                b'Empty:\n', b'\t\n', b'X: \x00\n', b'X: \x7f\n', b'X: \xff\n', b'X: \x1b\n']:
        check(record() + bad, True, True)
    for replacement in [b'install ok', b'install ok future', b'future ok installed', b'install broken installed']:
        check(record().replace(b'install ok installed', replacement), True, True)
    for replacement in [b'Bad_Name', b'a', b'example-agent:amd64']:
        check(record().replace(b'example-agent', replacement), False, True)
    check(record(arch='bad_arch'), True, True)
    check(record().replace(b'install ok', b'install\xc2\xa0ok'), True, True)
    check(record() + b'X: \xc2\x85\n', True, True)
    check(record().replace(b'\n', b'\r\n'), True, True)
    check(record() + b'\n' + b'broken\n', True, True)
    check(record() + b'sTATUS: purge ok config-files\n', True, True)
    check(record() + b'Package: unrelated\n', True, True)
    check(record('unrelated') + b'Package: example-updater\n', True, True)
    check(record() + b'X: ' + b'a' * 65536, True, True)
    check(record() + b'X: ' + b'a' * 1048576, True, True)
    # Exact byte/count boundaries, with independent expectations.
    r = record('unrelated')
    full_record = r + b'X: ' + b'a' * (65536 - len(r) - 4) + b'\n'
    check(full_record, False, False)
    check(full_record + b'x', False, True)
    check((r + b'\n') * 4096, False, False)
    check((r + b'\n') * 4097, False, True)
    fields = r + b''.join(f'X-{i}: v\n'.encode() for i in range(125))
    check(fields, False, False)
    check(fields + b'Extra: v\n', False, True)
    padded = (full_record + b'\n') * 15
    last_size = 1048576 - len(padded)
    last = r + b'X: ' + b'a' * (last_size - len(r) - 4) + b'\n'
    check(padded + last, False, False)
    check(padded + last + b'x', False, True)

    root = base / 'status'; root.mkdir()
    status = root / 'dpkg-status'; status.write_bytes(record())
    canary = base / 'sibling-canary'; canary.write_bytes(b'untouched')

    def snap():
        result = {}
        for p in [base, *base.rglob('*')]:
            s = p.lstat()
            data = os.readlink(p) if stat.S_ISLNK(s.st_mode) else p.read_bytes() if stat.S_ISREG(s.st_mode) else None
            result[str(p.relative_to(base))] = (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid,
                                                s.st_nlink, s.st_mtime_ns, s.st_ctime_ns, data)
        return result
    before = snap(); canary.write_bytes(b'changed'); assert snap() != before
    canary.write_bytes(b'untouched')

    def invoke(args, namespace=None):
        global checked
        out, err = io.StringIO(), io.StringIO()
        before = snap()
        def denied(*a, **k):
            raise AssertionError('unexpected adapter execution')
        with patch.object(sys, 'argv', ['guard', *args]), patch.object(subprocess, 'run', denied), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                exec(code, {} if namespace is None else namespace)
            except SystemExit as e:
                assert e.code == 2, e.code
            else:
                raise AssertionError('offline route did not exit 2')
        assert snap() == before, 'fixture or sibling mutated'
        assert 'Traceback' not in err.getvalue() and 'CLEAR' not in out.getvalue()
        assert 'example-agent' not in out.getvalue() + err.getvalue()
        checked += 1
        return out.getvalue(), err.getvalue()

    output, _ = invoke(['--fixture-status-root', str(root)])
    assert json.loads(output)['package_evidence'] is True
    for data in [b'', record('unrelated'), record() + b'X: \xffSECRET\n', b'x' * 1048577]:
        status.write_bytes(data)
        output, _ = invoke(['--fixture-status-root', str(root)])
        assert 'SECRET' not in output
    status.unlink()
    invoke(['--fixture-status-root', str(root)])
    status.symlink_to(canary); invoke(['--fixture-status-root', str(root)]); status.unlink()
    os.mkfifo(status); invoke(['--fixture-status-root', str(root)]); status.unlink()
    status.mkdir(); invoke(['--fixture-status-root', str(root)]); status.rmdir()
    status.write_bytes(record())
    hardlink = base / 'hardlink'; os.link(status, hardlink)
    _, error = invoke(['--fixture-status-root', str(root)]); assert error
    hardlink.unlink()
    link = base / 'linked'; link.symlink_to(root, target_is_directory=True)
    for value in [str(link), str(link / 'child'), '/', '.', str(root / '..'), '/tmp/synthetic',
                  '/dev/shm/synthetic', '/run/user/1/synthetic', str(root) + '/./']:
        _, error = invoke(['--fixture-status-root', value]); assert error
    # Inject read errors and identity changes without host probes or race loops.
    reader = ns['read_status']
    with patch.object(os, 'read', side_effect=OSError('SECRET')):
        try: reader(str(root))
        except (OSError, ValueError): pass
        else: raise AssertionError('read error accepted')
    with patch.object(os, 'read', side_effect=OSError('SECRET')):
        _, error = invoke(['--fixture-status-root', str(root)])
        assert error and 'SECRET' not in error
    with patch.object(os, 'read', side_effect=NotImplementedError('SECRET')):
        _, error = invoke(['--fixture-status-root', str(root)])
        assert error and 'SECRET' not in error
    original_stat = os.stat
    def unreadable(path, *args, **kwargs):
        s = original_stat(path, *args, **kwargs)
        if path == 'dpkg-status':
            values = list(s); values[0] &= ~0o444
            return os.stat_result(values)
        return s
    with patch.object(os, 'stat', unreadable), \
            patch.object(os, 'supports_dir_fd', os.supports_dir_fd | {unreadable}), \
            patch.object(os, 'supports_follow_symlinks', os.supports_follow_symlinks | {unreadable}):
        try: reader(str(root))
        except ValueError: pass
        else: raise AssertionError('unreadable input accepted')
    original_fstat = os.fstat
    def mismatch(fd):
        s = original_fstat(fd)
        values = list(s); values[1] += 1
        return os.stat_result(values)
    with patch.object(os, 'fstat', mismatch):
        try: reader(str(root))
        except (OSError, ValueError): pass
        else: raise AssertionError('identity race accepted')
    with patch.dict(os.__dict__, {}, clear=False):
        saved_flag = os.O_NOFOLLOW
        del os.O_NOFOLLOW
        try:
            _, error = invoke(['--fixture-status-root', str(root)]); assert error
        finally:
            os.O_NOFOLLOW = saved_flag
    reads_done = False
    original_read = os.read
    def mark_read(*args):
        global reads_done
        reads_done = True
        return original_read(*args)
    def after_read_mismatch(fd):
        return mismatch(fd) if reads_done else original_fstat(fd)
    with patch.object(os, 'read', mark_read), patch.object(os, 'fstat', after_read_mismatch):
        try: reader(str(root))
        except ValueError: pass
        else: raise AssertionError('post-read identity change accepted')
    # Ordering control: make reader/parser calls fail if live/invalid routes reach them.
    import ast
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in ['read_status', 'parse_status', 'query']:
            node.body = [ast.Raise(exc=ast.Call(func=ast.Name(id='AssertionError', ctx=ast.Load()),
                                              args=[ast.Constant('unexpected reader/parser/query')], keywords=[]))]
    ordering = compile(ast.fix_missing_locations(tree), str(guard), 'exec')
    saved = code; code = ordering
    for args in [[], ['--unknown'], ['--fixture-status-root'], ['--fixture-status-root', str(root), 'extra']]:
        invoke(args)
    code = saved
    print(f'PASS: {checked} focused status assertions; one process; preservation, race/error and ordering controls')
    sys.exit(0)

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
