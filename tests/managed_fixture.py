"""Test-only adapter: checks launcher flags, then runs the real worker without a PID 1.

This is deliberately NOT a CPU/RAM/time-limit enforcement test. Never used by release code.
"""
import base64
import hashlib
import hmac
import os
import shlex
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SECRET = os.urandom(20)


def test_key(path):
    path.write_bytes(base64.b32encode(SECRET))
    path.chmod(0o600)


def code(step):
    digest = hmac.digest(SECRET, struct.pack('!Q', step), hashlib.sha1)
    return f'{struct.unpack_from("!I", digest, digest[-1] & 15)[0] & 0x7fffffff:010d}'[-6:]


def browser(origin, link, snapshot=None, expected=200, origin_header=None):
    assert link.startswith(origin + '/approve/')
    req = urllib.request.Request(link)
    if snapshot is not None:
        req.data = urllib.parse.urlencode({'code': snapshot, 'idle_minutes': 5}).encode()
        req.add_header('Origin', origin_header or origin)
    try:
        with urllib.request.urlopen(req, timeout=4) as r:
            assert r.status == expected, r.status
            assert r.headers['Cache-Control'] == 'no-store'
            assert r.headers['Referrer-Policy'] == 'no-referrer'
            return r.read().decode()
    except urllib.error.HTTPError as e:
        assert e.code == expected, e.code
        return e.read().decode()


def next_code(startup):
    # Service restart consumes the current step and the next one. A +1 code
    # first becomes usable when the server wall-clock enters startup + 1.
    while int(time.time()) // 30 <= startup:
        time.sleep(0.1)
    return code(startup + 2)


def launch(command, root):
    command = shlex.split(command.decode())
    assert command[:3] == ['LC_ALL=C', 'exec', '/usr/bin/systemd-run']
    assert command[-4:-1] == ['/usr/bin/python3', '-I', '-c']
    for arg in ['--no-ask-password', '--pipe', '--wait', '--collect', '--uid=bench',
                '--expand-environment=no', '--service-type=exec', '--unit=claude-ssh-task.service',
                '--property=CPUQuota=100%', '--property=MemoryMax=256M',
                '--property=MemorySwapMax=0', '--property=KillMode=control-group']:
        assert arg in command[3:-4], command[:-1]
    assert any(a.startswith('--property=RuntimeMaxSec=') for a in command[3:-4])
    worker = command[-1]
    assert "    verify_limits()\n" in worker
    return subprocess.Popen([sys.executable, '-I', '-c', worker.replace('    verify_limits()\n', '')],
                            cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
