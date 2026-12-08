"""Standalone wire smoke test; pass the compiled claude-ssh path."""
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import urllib.request


def main(binary):
    with tempfile.TemporaryDirectory() as tmp:
        cfg = Path(tmp) / 'config.toml'
        env = dict(os.environ, CLAUDE_SSH_CONFIG=str(cfg), RUST_LOG='info', NO_COLOR='1')
        for text, error in [(None, '读取失败'), ('listen="0.0.0.0:8810"', '只允许回环'),
                            ('[[hosts]]\nalias="bad host"', '无效主机别名'),
                            ('[[hosts]]\nalias="alpha"\n[[hosts]]\nalias="ALPHA"', '重复主机别名')]:
            if text is not None:
                cfg.write_text(text)
            p = subprocess.run([binary], cwd=tmp, env=env, capture_output=True, timeout=5)
            assert p.returncode and error in p.stderr.decode(), p.stderr
        cfg.write_text('listen="127.0.0.1:0"\n[[hosts]]\nalias="alpha"\n')
        with subprocess.Popen([binary], cwd=tmp, env=env, stdout=subprocess.PIPE) as p:
            try:
                line = p.stdout.readline().decode()
                url = 'http://' + re.search(r'127\.0\.0\.1:\d+', line)[0] + '/mcp'
                base = {'Content-Type': 'application/json', 'Accept': 'application/json, text/event-stream'}
                info = {'name': 'wire-smoke', 'version': '1'}
                def send(method, params, version, request_id=1, modern=False):
                    headers = dict(base, **{'MCP-Protocol-Version': version})
                    payload = {'jsonrpc': '2.0', 'method': method, 'params': params.copy()}
                    if request_id is not None:
                        payload['id'] = request_id
                    if modern:
                        headers['Mcp-Method'] = method
                        if method == 'tools/call':
                            headers['Mcp-Name'] = params['name']
                        prefix = 'io.modelcontextprotocol/'
                        payload['params']['_meta'] = {prefix+'protocolVersion': version, prefix+'clientInfo': info, prefix+'clientCapabilities': {}}
                    req = urllib.request.Request(url, json.dumps(payload).encode(), headers, method='POST')
                    with urllib.request.urlopen(req, timeout=4) as r:
                        assert r.headers.get('Mcp-Session-Id') is None
                        if request_id is None:
                            assert r.status == 202
                            return
                        assert r.status == 200 and r.headers.get_content_type() == 'application/json'
                        reply = json.load(r)
                        assert reply['id'] == request_id and 'result' in reply, reply
                        return reply['result']
                for version, modern in [('2025-11-25', False), ('2026-07-28', True)]:
                    if not modern:
                        result = send('initialize', {'protocolVersion': version, 'clientInfo': info, 'capabilities': {}}, version)
                        assert result['protocolVersion'] == version and result['serverInfo']['name'] == 'claude-ssh'
                        send('notifications/initialized', {}, version, None)
                    tools = send('tools/list', {}, version, modern=modern)['tools']
                    assert [tool['name'] for tool in tools] == ['edit_file', 'hosts', 'read', 'run', 'search', 'totp', 'transfer']
                    for args, ok in [({}, True), ({'host': 'alpha'}, True), ({'host': 'unknown'}, False), ({'sample': True}, False)]:
                        result = send('tools/call', {'name': 'hosts', 'arguments': args}, version, modern=modern)
                        assert result.get('isError', False) != ok, result
                        if ok:
                            assert result['structuredContent'] == {'hosts': [{'alias': 'alpha', 'state': 'unknown'}]}
                    print(version, 'list/call/error JSON OK')
                p.send_signal(signal.SIGTERM)
                assert p.wait(timeout=5) == 0
                print('SIGTERM and invalid-config checks OK')
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()

if __name__ == '__main__':
    main(str(Path(sys.argv[1]).resolve()))
