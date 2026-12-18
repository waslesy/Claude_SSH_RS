"""Runs inside the transient unit. No user input is executed before cgroup checks and GO."""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import threading


def verify_limits():
    cgroup = next(line[3:] for line in Path('/proc/self/cgroup').read_text().splitlines()
                  if line.startswith('0::/'))
    here = Path('/sys/fs/cgroup') / cgroup.lstrip('/')
    quota, period = (int(n) for n in (here / 'cpu.max').read_text().split())
    if (not cgroup.endswith('/claude-ssh-task.service') or not 0 < quota <= period
            or not 0 < int((here / 'memory.max').read_text()) <= 256 * 1024**2
            or int((here / 'memory.swap.max').read_text()) != 0):
        raise RuntimeError('required cgroup CPU, RAM, and swap limits are not effective')


def verify_sandbox():
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines())
    if (os.getuid() == 0 or int(status['CapEff'], 16) != 0
            or int(status['NoNewPrivs']) != 1 or int(status['Seccomp']) != 2):
        raise RuntimeError('required identity or syscall restrictions are not effective')
    for path in ('/', '/run', '/dev/shm', '/sys/fs/cgroup'):
        if not os.statvfs(path).f_flag & os.ST_RDONLY:
            raise RuntimeError(f'required read-only mount not effective: {path}')
    logs = Path('/logs')
    if logs.is_symlink() or (logs.exists() and not os.statvfs(logs).f_flag & os.ST_RDONLY):
        raise RuntimeError('invalid log mount')
    for path in logs.iterdir() if logs.exists() else ():
        if not path.is_file() or not os.statvfs(path).f_flag & os.ST_RDONLY:
            raise RuntimeError('log is not a read-only file mount')
    with open('/proc/self/net/dev') as net:
        if any(line.split(':')[0].strip() != 'lo' for line in list(net)[2:]):
            raise RuntimeError('private network not effective')


def main():
    verify_limits()
    if sys.argv[1:] == ['sandbox']:
        verify_sandbox()
    output = sys.stdout.buffer
    lock = threading.Lock()

    def send(tag, data=b''):
        with lock:
            output.write(tag + struct.pack('!I', len(data)) + data)
            output.flush()

    send(b'R')
    incoming = sys.stdin.buffer
    prefix = incoming.read(4)
    if len(prefix) != 4:
        return
    size = struct.unpack('!I', prefix)[0]
    if not 0 < size <= 12 * 1024:
        return
    spec = json.loads(incoming.read(size))
    expected = spec['source_len']
    if not 0 <= expected <= 64 * 1024:
        return
    source = incoming.read(expected)
    if len(source) != expected:
        return
    argv = spec['argv']
    cwd = spec['cwd']
    if (cwd is not None and (not os.path.isdir(cwd) or not os.access(cwd, os.X_OK))
            or not shutil.which(argv[0], path=os.environ.get('PATH', os.defpath))):
        send(b'T', json.dumps({'state': 'not_started', 'reason': 'exec_failed',
                               'detail': 'executable or working directory unavailable'}).encode())
        return
    send(b'G')
    if incoming.read(1) != b'\x01':
        return  # EOF after a partial upload is not authorization to run partial source.
    # The gateway keeps its input pipe open after GO. EOF terminates only this
    # worker. systemd then stops its cgroup, including detached descendants.
    def watch_owner():
        try:
            if os.read(incoming.fileno(), 1) == b'C':
                send(b'C')
        finally:
            os._exit(125)

    threading.Thread(target=watch_owner, daemon=True).start()
    try:
        child = subprocess.Popen(argv, cwd=spec['cwd'], stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 env={k: v for k, v in os.environ.items() if k != 'NODE_OPTIONS'})
    except OSError as e:
        send(b'T', json.dumps({'state': 'not_started', 'reason': 'exec_failed',
                               'detail': str(e)}).encode())
        return

    def pump(f, tag):
        with f:
            while chunk := f.read1(4096):
                send(tag, chunk)

    threads = [threading.Thread(target=pump, args=(child.stdout, b'O')),
               threading.Thread(target=pump, args=(child.stderr, b'E'))]
    for t in threads:
        t.start()
    try:
        with child.stdin:
            child.stdin.write(source)
    except BrokenPipeError:
        pass  # A program can finish without consuming all of its stdin.
    code = child.wait()
    for t in threads:
        t.join()
    state = {'state': 'exited', 'exit_code': code} if code >= 0 else {'state': 'signaled', 'signal': -code}
    send(b'T', json.dumps(state).encode())


if __name__ == '__main__':
    main()
