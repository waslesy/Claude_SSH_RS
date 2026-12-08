"""Linux local protocol regression, no network or credentials required."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

HELPER = Path(__file__).resolve().parents[1] / 'src/download.py'


def reader(path):
    return subprocess.Popen([sys.executable, '-I', '-S', HELPER, path],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE)


with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp) / 'fixture'
    data = os.urandom(3910890)
    path.write_bytes(data)
    for start, end in [(0, len(data)), (65535, 65537), (65536, len(data)), (0, 0)]:
        t = time.monotonic()
        with reader(path) as p:
            assert json.loads(p.stdout.read(256))['total'] == len(data)
            p.stdin.write(f'{start} {end}\n'.encode())
            p.stdin.flush()
            first = p.stdout.read(1)
            t1 = time.monotonic()
            received = first + p.stdout.read()
            t2 = time.monotonic()
            assert p.wait() == 0 and received == data[start:end]
            print(start, end, 'sha256', hashlib.sha256(received).hexdigest(),
                  'first_ms', round((t1-t)*1000, 2), 'last_ms', round((t2-t)*1000, 2))
    with reader(path) as p:
        p.stdout.read(256)
        path.write_bytes(b'changed')
        body, _ = p.communicate(b'0 65536\n')
        assert p.returncode != 0 and not body
