"""Exercise the local-only download over the actual MCP stdio connection."""
import hashlib
import json
import os
import select
import subprocess
import time

from managed_fixture import next_code


def download_check(binary, config, root):
    source = root / 'send.bin'
    source.write_bytes(os.urandom(150000))
    dest = root / 'local.bin'
    with subprocess.Popen([binary, '--stdio'], env=dict(os.environ, CLAUDE_SSH_CONFIG=str(config)),
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as proc:
        serial = 0

        def call(method, params, notification=False):
            nonlocal serial
            serial += 1
            request = dict(jsonrpc='2.0', method=method, params=params)
            if not notification:
                request['id'] = serial
            proc.stdin.write(json.dumps(request).encode() + b'\n')
            proc.stdin.flush()
            if notification:
                return None
            assert select.select([proc.stdout], [], [], 20)[0], method
            reply = json.loads(proc.stdout.readline())
            assert reply['id'] == serial and 'result' in reply, method
            return reply['result']

        def download(target, otp, remote=source):
            return call('tools/call', {'name': 'download', 'arguments': {
                'host': 'correct', 'remotePath': str(remote), 'localPath': str(target), 'code': otp}})

        try:
            call('initialize', {'protocolVersion': '2025-11-25', 'capabilities': {},
                                'clientInfo': {'name': 'stdio-fixture', 'version': '1'}})
            startup = int(time.time()) // 30
            call('notifications/initialized', {}, notification=True)
            names = {tool['name'] for tool in call('tools/list', {})['tools']}
            assert 'download' in names and 'transfer' not in names
            wrong = 'not-a-code'
            assert download(dest, wrong)['isError'] and not dest.exists()
            otp = next_code(startup)
            assert download(dest, otp, root / 'denied.bin')['isError'] and not dest.exists()
            result = download(dest, otp)
            assert not result.get('isError'), 'valid stdio download failed'
            payload = result['structuredContent']
            assert payload['sha256'] == hashlib.sha256(source.read_bytes()).hexdigest()
            assert payload['bytes'] == source.stat().st_size and dest.read_bytes() == source.read_bytes()
            assert download(dest, otp)['isError'] and dest.read_bytes() == source.read_bytes()
            another = root / 'replay.bin'
            assert download(another, otp)['isError'] and not another.exists()
            assert not list(root.glob('.claude-download-*.part'))
            print('STDIO download: binary SHA-256, whitelist, TOTP replay, no overwrite and no temporary residue OK')
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise
