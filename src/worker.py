"""Runs inside the transient unit. No user input is executed before cgroup checks and GO."""
import json
import os
from pathlib import Path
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


def main():
    verify_limits()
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
    if len(source) != expected or incoming.read(1) != b'\x01':
        return  # EOF after a partial upload is not authorization to run partial source.
    argv = spec['argv']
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
