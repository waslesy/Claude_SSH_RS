"""Run on the Beijing acceptance host. Uses public MCP HTTP and local observers.
Arguments: output directory, followed by test groups (1, 23, 4, 5, 6).
Writes JSONL without HTTP credentials, OTPs or private keys.
"""
import concurrent.futures as cf
import hashlib
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess as sp
import sys
import threading
import time

BASE = Path('/opt/claude-ssh-accept-3018e8c')
HOST = 'beijing-accept'
GATEWAY = 'claude-ssh-accept-3018e8c.service'
SSHD = 'claude-ssh-accept-sshd-3018e8c.service'
UNIT = 'claude-ssh-task.service'
DIR = Path(sys.argv[1]).resolve()
DIR.mkdir(mode=0o700, exist_ok=True)
LOG = DIR / 'observations.jsonl'
lock = threading.Lock()
HEADERS = {'Authorization': 'Bearer ' + (BASE / 'bearer').read_text().strip(),
           'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream',
           'MCP-Protocol-Version': '2025-11-25'}


def command(*args):
    return sp.check_output(args, text=True).strip()


def pid(unit):
    return int(command('systemctl', 'show', '-p', 'MainPID', '--value', unit))


def children(ppid):
    found = set()
    for entry in Path(f'/proc/{ppid}/task').glob('*/children'):
        try:
            found.update(map(int, entry.read_text().split()))
        except FileNotFoundError:
            continue
    return sorted(found)


def master_pid():
    for proc in children(pid(GATEWAY)):
        try:
            args = Path(f'/proc/{proc}/cmdline').read_bytes().split(b'\0')
        except FileNotFoundError:
            continue
        if b'-M' in args:
            return proc
    raise RuntimeError('OpenSSH master not found')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def event(label, **fields):
    with lock, LOG.open('a') as out:
        print(json.dumps(dict(label=label, unix=time.time(), **fields)), file=out)


class Client:
    def __init__(self, label, direct=False, version='2025-11-25'):
        self.label = label
        self.direct = direct
        self.version = version
        if direct:
            self.conn = http.client.HTTPConnection('127.0.0.1', 18713, timeout=33)
        else:
            self.conn = http.client.HTTPSConnection('82.157.55.42', timeout=33)

    def send(self, body):
        headers = dict(HEADERS, **{'MCP-Protocol-Version': self.version})
        if self.direct:
            headers.pop('Authorization')
            headers['X-Claude-SSH-Principal'] = 'accept-3018e8c'
        path = '/mcp' if self.direct else '/claude-ssh-accept-3018e8c/mcp'
        self.conn.request('POST', path, body, headers)

    def start(self, tool, args, rid=1):
        body = json.dumps(dict(jsonrpc='2.0', id=rid, method='tools/call',
                               params=dict(name=tool, arguments=args))).encode()
        self.rid = rid
        self.start_time = time.monotonic()
        self.send(body)

    def finish(self, label, page=False):
        response = self.conn.getresponse()
        raw = response.read()
        result = json.loads(raw)
        assert result.get('id') == self.rid, result.get('id')
        content = result.get('result', {}).get('structuredContent')
        elapsed = (time.monotonic() - self.start_time) * 1000
        receipt = result
        if page:
            receipt = dict(id=result.get('id'), size=len(raw), sha256=digest(raw))
        event(label, client=self.label, http=response.status, content_type=response.getheader('Content-Type'), version=self.version, session=response.getheader('Mcp-Session-Id'),
              elapsed_ms=round(elapsed, 2), receipt=receipt)
        return content if content is not None else result

    def call(self, tool, label, rid=1, page=False, **args):
        self.start(tool, args, rid)
        return self.finish(label, page)

    def close(self):
        self.conn.close()


def read(client, label, path, **kw):
    return client.call('read', label, host=HOST, path=str(path), **kw)


def run(client, label, source, **kw):
    return client.call('run', label, host=HOST, risk='green', language='python', source=source, **kw)


def page(client, label, result, stream):
    offset = 0
    data = bytearray()
    while True:
        part = client.call('read', label + '-page', page=True, output_id=result['output_id'],
                           stream=stream, offset=offset, limit=12288)
        data.extend(part['text'].encode())
        if 'next_offset' not in part:
            event(label, stream=stream, bytes=len(data), sha256=digest(data),
                  tail=data[-36:].decode(), partial=part['partial'])
            return bytes(data), part['partial']
        offset = part['next_offset']


def fixture(name):
    path = DIR / (name + '.txt')
    path.write_text(f'fixture-{DIR.name}-{name}\nTAIL-{name}\n')
    return path


def check_file(result, path):
    assert result['text'].encode() == path.read_bytes() and result['sha256'] == digest(path.read_bytes())


def wait_for(predicate, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        result = predicate()
        if result:
            return result
        time.sleep(.025)
    raise TimeoutError(predicate.__name__)


def restart_sshd(config):
    sp.run(['/usr/sbin/sshd', '-t', '-f', str(config)], check=True)
    sp.run(['systemctl', 'restart', SSHD], check=True)


def journal(unit, start, label):
    text = command('journalctl', '-u', unit, '--since', f'@{int(start)}', '-o', 'short-precise', '--no-pager')
    # DEBUG1 can include paths / fingerprints. Save only lifecycle lines.
    lines = [line for line in text.splitlines() if any(s in line.lower() for s in (
        'connection from', 'accepted publickey', 'maxstartups', 'preauth', 'disconnected',
        'starting session', 'close session', 'session_close', 'channel ', 'timed out', 'stopping', 'failed'))]
    (DIR / (label + '.journal.txt')).write_text('\n'.join(lines) + '\n')


def handshake():
    cfg = BASE / 'sshd.conf'
    original = cfg.read_bytes()
    start = time.time()
    c = Client('A')
    gw = pid(GATEWAY)
    try:
        cfg.write_bytes(b'LogLevel DEBUG1\n' + original)
        restart_sshd(cfg)
        path = fixture('handshake')
        check_file(read(c, '1-before', path), path)
        master = master_pid()
        # Offer a legacy KEX outside the candidate client's default list for one call.
        cfg.write_bytes(b'LogLevel DEBUG1\nKexAlgorithms diffie-hellman-group1-sha1\n' + original)
        restart_sshd(cfg)
        try:
            os.kill(master, signal.SIGTERM)
        except ProcessLookupError:
            pass

        def master_exited():
            try:
                return Path(f'/proc/{master}/stat').read_text().rsplit(')', 1)[1].split()[0] == 'Z'
            except FileNotFoundError:
                return True

        wait_for(master_exited, 3)
        event('1-trigger', gateway=gw, previous_master=master,
              kex='diffie-hellman-group1-sha1')
        failed = read(c, '1-handshake-rejected', path)
        assert failed.get('result', {}).get('isError') or 'error' in failed, failed
        cfg.write_bytes(b'LogLevel DEBUG1\n' + original)
        restart_sshd(cfg)
        check_file(read(c, '1-first-recovery', path), path)
        assert pid(GATEWAY) == gw
        event('1-pass', gateway=gw, master_after=children(gw))
    finally:
        c.close()
        journal(SSHD, start, '1-sshd')
        cfg.write_bytes(original)
        restart_sshd(cfg)


HEART = '''import os,time
from pathlib import Path
p=os.fork()
role='parent' if p else 'child'
f=Path('/tmp/'+TAG+'-'+role)
while True:
 f.write_text(f'{os.getpid()} {time.time()}')
 time.sleep(.08)
'''


def heartbeat_snapshot(worker, tag):
    root = Path(f'/proc/{worker}/root/tmp')
    result = {}
    for role in ('parent', 'child'):
        try:
            proc, stamp = (root / (tag + '-' + role)).read_text().split()
            result[role] = [int(proc), float(stamp)]
        except (OSError, ValueError):
            return None
    return result


def cancellation():
    cfg = BASE / 'sshd.conf'
    original = cfg.read_bytes()
    control = DIR / 'unrelated-heartbeat.txt'
    watcher = sp.Popen([sys.executable, '-c',
        'import sys,time; from pathlib import Path\nwhile True:\n Path(sys.argv[1]).write_text(str(time.time())); time.sleep(.06)',
        str(control)])
    start = time.time()
    c = Client('control')
    try:
        cfg.write_bytes(b'LogLevel DEBUG1\n' + original)
        restart_sshd(cfg)
        for i in range(3):
            r = run(c, f'3-short-before-{i}', 'print("control")')
            assert r['exit_code'] == 0
        masters = children(pid(GATEWAY))
        server = children(pid(SSHD))
        event('3-baseline', masters=masters, sshd_children=server)
        for i in range(12):
            tag = DIR.name + '-' + str(i)
            a = Client('A')
            a.start('run', dict(host=HOST, risk='green', language='python', timeout_ms=3600,
                                source='TAG=' + repr(tag) + '\n' + HEART))
            def started():
                worker = pid(UNIT)
                if worker:
                    snap = heartbeat_snapshot(worker, tag)
                    if snap:
                        return worker, snap
            worker, snap = wait_for(started, 2)
            mark = time.time()
            first = snap
            if i:
                a.conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
                a.close()
                event('2-cancel-transport', iteration=i, action='abort public HTTP connection',
                      worker=worker, tasks=snap, timestamp=mark)
            while any(Path(f'/proc/{p}').exists() for p, _ in first.values()):
                snap = heartbeat_snapshot(worker, tag) or snap
                if time.time() - mark > 5:
                    raise TimeoutError('task processes still exist')
                time.sleep(.025)
            stopped = time.time()
            if not i:
                a.finish('2-natural-client')
                a.close()
            event('2-stopped', iteration=i, start=first, last=snap, stopped=stopped,
                  ms_after_trigger=round((stopped-mark)*1000), unrelated=float(control.read_text()),
                  unrelated_pid=watcher.pid, gateway_children=children(pid(GATEWAY)),
                  sshd_children=children(pid(SSHD)))
            wait_for(lambda: pid(UNIT) == 0, 3)
        assert children(pid(GATEWAY)) == masters and children(pid(SSHD)) == server
        assert run(c, '3-short-after', 'print("control")')['exit_code'] == 0
        event('3-pass', masters=masters, sshd_children=server)
    finally:
        watcher.terminate()
        watcher.wait()
        c.close()
        journal(SSHD, start, '23-sshd')
        journal(UNIT, start, '23-systemd')
        cfg.write_bytes(original)
        restart_sshd(cfg)


def cancel_probe():
    start = time.time()
    for mode in ('notify', 'public', 'direct'):
        direct = mode == 'direct'
        tag = DIR.name + '-' + mode
        a = Client(mode, direct=direct)
        a.start('run', dict(host=HOST, risk='green', language='python', timeout_ms=14000,
                            source='TAG=' + repr(tag) + '\n' + HEART), rid=48)
        def started():
            worker = pid(UNIT)
            snap = heartbeat_snapshot(worker, tag) if worker else None
            return (worker, snap) if snap else None
        worker, first = wait_for(started, 4)
        trigger = time.time()
        event('cancel-trigger', mode=mode, version=a.version, trigger=trigger, tasks=first, worker=worker)
        if mode == 'notify':
            n = Client('notification', version='2025-03-26')
            n.send(json.dumps(dict(jsonrpc='2.0', method='notifications/cancelled',
                                   params={'requestId': 48, 'reason': 'regression test'})))
            response = n.conn.getresponse()
            event('cancel-notification', status=response.status, body=response.read().decode())
            n.close()
        else:
            a.conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            a.close()
        last = first
        while any(Path(f'/proc/{p}').exists() for p, _ in first.values()):
            last = heartbeat_snapshot(worker, tag) or last
            assert time.time() - trigger < 16
            time.sleep(.03)
        event('cancel-stopped', mode=mode, trigger=trigger, last=last,
              latency_ms=round((time.time()-trigger)*1000, 2))
        if mode == 'notify':
            a.finish('cancel-notify-result')
            a.close()
        wait_for(lambda: pid(UNIT) == 0, 4)
        c = Client('after-' + mode)
        assert run(c, 'cancel-short', 'print("control")')['exit_code'] == 0
        c.close()
    for unit, name in [(GATEWAY, 'cancel-gateway'), (UNIT, 'cancel-systemd')]:
        text = command('journalctl', '-u', unit, '--since', f'@{int(start)}', '-o', 'short-precise', '--no-pager')
        lines = [line for line in text.splitlines() if any(x in line for x in (
            'run cancellation observed', 'runtime time limit', 'status=125', 'Stopped', 'Deactivated'))]
        (DIR / (name + '.txt')).write_text('\n'.join(lines) + '\n')


def dual():
    c = Client('A')
    for size in (768 * 1024, 2304 * 1024):
        for code, order in [(0, (2, 1)), (7, (1, 2))]:
            label = f'4-{size}-{code}'
            source = f'''import os
for fd in {order}:
 for i in range({size // 4096}):
  os.write(fd, bytes([64+fd])*4096)
 os.write(fd, f'\\nTAIL-{{fd}}-{code}\\n'.encode())
raise SystemExit({code})'''
            result = run(c, label, source, timeout_ms=20000)
            assert result['exit_code'] == code
            for fd, stream in [(1, 'stdout'), (2, 'stderr')]:
                got, partial = page(c, label, result, stream)
                expected = bytes([64+fd]) * size + f'\nTAIL-{fd}-{code}\n'.encode()
                assert result[stream + '_truncated'] and not result[stream + '_partial']
                assert got == expected and not partial
    quota = run(c, '4-quota', 'print("Q"*(3*1024*1024)); print("END")', timeout_ms=20000)
    prefix, partial = page(c, '4-quota', quota, 'stdout')
    assert quota['stdout_partial'] and not quota['stderr_partial']
    assert prefix == b'Q' * (3 * 1024 * 1024) and partial
    start = time.time()
    tag = DIR.name + '-output'
    a = Client('break')
    a.start('run', dict(host=HOST, risk='green', language='python', timeout_ms=5500,
                        source=f'import time; from pathlib import Path\nprint("{tag}",flush=True)\nPath("/tmp/{tag}").touch()\ntime.sleep(20)'))
    def output_ready():
        worker = pid(UNIT)
        return worker and Path(f'/proc/{worker}/root/tmp/{tag}').exists()
    wait_for(output_ready, 3)
    time.sleep(.3)
    master = master_pid()
    os.kill(master, signal.SIGTERM)
    r = a.finish('4-disconnect-after-output')
    assert r['stdout'].strip() == tag and r['state'] == 'unknown' and 'exit_code' not in r
    journal(SSHD, start, '4-disconnect-sshd')
    wait_for(lambda: pid(UNIT) == 0, 8)


def rss(process):
    return {ln.split(':')[0]: int(ln.split()[1]) for ln in Path(f'/proc/{process}/status').read_text().splitlines()
            if ln.startswith(('VmRSS:', 'VmHWM:'))}


def overlap():
    path = fixture('B')
    b = Client('B')
    a = Client('A')
    gp = pid(GATEWAY)
    event('5-rss-before', gateway=rss(gp), client_harness=rss(os.getpid()))
    for i in range(5):
        check_file(read(b, f'5-baseline-{i}', path), path)
    entered = threading.Event()
    def export():
        started = time.monotonic()
        r = run(a, '5-export', 'print("D" * (640*1024)); print("TAIL-EXPORT")')
        assert r['exit_code'] == 0 and r['stdout_truncated']
        entered.set()
        data, partial = page(a, '5-export', r, 'stdout')
        assert data == b'D' * (640 * 1024) + b'\nTAIL-EXPORT\n' and not partial
        return started, time.monotonic()
    stamps = []
    with cf.ThreadPoolExecutor(max_workers=1) as pool:
        task = pool.submit(export)
        assert entered.wait(10)
        for i in range(5):
            begin = time.monotonic()
            check_file(read(b, f'5-overlap-{i}', path), path)
            stamps.append((begin, time.monotonic()))
        start, end = task.result()
    event('5-overlap-evidence', interval_ms=round((end-start)*1000, 2),
          per_read_overlap_ms=[round(max(0, min(t,end)-max(s,start))*1000,2) for s,t in stamps],
          gateway=rss(gp), client_harness=rss(os.getpid()))
    assert all(start <= s < t <= end for s, t in stamps)


def same_id():
    import shlex
    cfg = BASE / 'sshd.conf'
    original = cfg.read_bytes()
    marker = DIR / '6-entered.txt'
    wrapper = DIR / 'delay-read.sh'
    wrapper.write_text('#!/bin/sh\ncase "$SSH_ORIGINAL_COMMAND" in\n'
                       f'*{shlex.quote(str(DIR / "pair-slow.txt"))}*) '
                       f'date +%s.%N > {shlex.quote(str(marker))}; sleep 1 ;;\n'
                       'esac\nexec /bin/sh -c "$SSH_ORIGINAL_COMMAND"\n')
    wrapper.chmod(0o700)
    try:
        cfg.write_bytes(f'ForceCommand {wrapper}\n'.encode() + original)
        restart_sshd(cfg)
        with cf.ThreadPoolExecutor(max_workers=2) as pool:
            for first, second in [('A', 'B'), ('B', 'A')]:
                slow_path, fast_path = DIR / 'pair-slow.txt', DIR / 'pair-fast.txt'
                slow_path.write_text(f'client-{first}\nTAIL-{first}\n')
                fast_path.write_text(f'client-{second}\nTAIL-{second}\n')
                marker.unlink(missing_ok=True)
                a, b = Client(first), Client(second)
                slow = pool.submit(read, a, '6-slow-' + first, slow_path, rid=77)
                wait_for(marker.exists, 4)
                event('6-remote-start', client=first, time=marker.read_text().strip())
                check_file(read(b, '6-fast-' + second, fast_path, rid=77), fast_path)
                assert not slow.done()
                check_file(slow.result(), slow_path)
                a.close()
                b.close()
        event('6-pass', delay='test sshd held first read after its SSH channel opened')
    finally:
        cfg.write_bytes(original)
        restart_sshd(cfg)


groups = {'cancel': cancel_probe, '1': handshake, '23': cancellation, '4': dual, '5': overlap, '6': same_id}
failed_groups = []
for group in sys.argv[2:]:
    try:
        event('group-start', group=group, gateway_pid=pid(GATEWAY),
              sha256=command('sha256sum', f'/proc/{pid(GATEWAY)}/exe').split()[0])
        groups[group]()
        event('group-pass', group=group)
    except Exception as exc:
        failed_groups.append(group)
        event('group-error', group=group, error=repr(exc))
        import traceback
        traceback.print_exc()

sys.exit(bool(failed_groups))
