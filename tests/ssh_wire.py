"""WSL/Linux integration: real OpenSSH client and ephemeral Paramiko loopback target.
Requires Python Paramiko available on PYTHONPATH. No VPS, daemon install or system config.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
import urllib.error
from file_wire import exercised
import urllib.request

import paramiko
from managed_fixture import browser, code, launch, next_code, test_key


def test(binary, root):
    keys = [paramiko.RSAKey.generate(2048) for _ in range(4)]
    host, wrong_host, valid, invalid = keys
    for name, k in [('good', valid), ('bad', invalid)]:
        k.write_private_key_file(str(root / name))
        (root / name).chmod(0o600)
    password_attempts, execs = [], []
    use_real_launcher = threading.Event()
    lost_terminal = threading.Event()
    lose_upload_reply = threading.Event()
    occupied = threading.Event()
    class Server(paramiko.ServerInterface):
        def check_auth_publickey(self, username, key):
            return paramiko.AUTH_SUCCESSFUL if username == 'bench' and key == valid else paramiko.AUTH_FAILED
        def get_allowed_auths(self, username):
            return 'publickey,password,keyboard-interactive'
        def check_auth_password(self, username, password):
            password_attempts.append('password')
            return paramiko.AUTH_FAILED
        def check_auth_interactive(self, username, submethods):
            password_attempts.append('interactive')
            return paramiko.AUTH_FAILED
        def check_channel_request(self, kind, chanid):
            return paramiko.OPEN_SUCCEEDED if kind == 'session' else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
        def check_channel_exec_request(self, channel, command):
            execs.append(command)
            self.command = command
            self.ready.set()
            return True
    sk = socket.socket()
    sk.bind(('127.0.0.1', 0))
    sk.listen()
    port = sk.getsockname()[1]
    for n, k in [('known', host), ('wrong', wrong_host)]:
        (root/n).write_text(f'[127.0.0.1]:{port} {k.get_name()} {k.get_base64()}\n')
    (root/'empty').touch()
    connections=[]
    def serve():
        while True:
            try:
                conn, _ = sk.accept()
            except OSError:
                return
            connections.append(1)
            threading.Thread(target=handle,args=(conn,),daemon=True).start()
    def handle(conn):
            t = paramiko.Transport(conn)
            try:
                sv = Server()
                sv.ready = threading.Event()
                t.add_server_key(host)
                t.start_server(server=sv)
                while t.is_active():
                    ch = t.accept(.2)
                    if ch is None: continue
                    assert sv.ready.wait(2)
                    sv.ready.clear()
                    # Existing file tests use a real shell on the loopback target.
                    # Managed tests selectively drive the real worker via a test-only fixture.
                    if sv.command.startswith(b'LC_ALL=C exec /usr/bin/systemd-run '):
                        if occupied.is_set():
                            ch.sendall_stderr(b'Failed to start transient service unit: Unit claude-ssh-task.service was already loaded.')
                            ch.send_exit_status(1)
                            ch.close()
                            continue
                        with ch.makefile('rb') as data:
                            if use_real_launcher.is_set():
                                task = sp.Popen(['/bin/sh', '-c', sv.command], cwd=root, stdin=sp.PIPE,
                                               stdout=sp.PIPE, stderr=sp.PIPE)
                            else:
                                task = launch(sv.command, root)
                            with task:
                                def pipe_input():
                                    try:
                                        with task.stdin:
                                            while part := data.read(1):
                                                task.stdin.write(part)
                                                task.stdin.flush()
                                    except (OSError, EOFError):
                                        pass
                                def pipe_error():
                                    try:
                                        while part := task.stderr.read1(4096):
                                            ch.sendall_stderr(part)
                                    except (OSError, EOFError):
                                        pass
                                threading.Thread(target=pipe_input, daemon=True).start()
                                errors = threading.Thread(target=pipe_error, daemon=True); errors.start()
                                try:
                                    while part := task.stdout.read1(4096):
                                        ch.sendall(part)
                                finally:
                                    if not t.is_active() and task.poll() is None:
                                        task.kill()
                                errors.join(4)
                                exit_status = task.wait(timeout=4)
                                if not lost_terminal.is_set():
                                    ch.send_exit_status(exit_status)
                        ch.shutdown_write()
                        ch.close()
                        continue
                    # Stream helper sends metadata before reading the selected range.
                    if b'out.write(header.ljust(256))' in sv.command:
                        with sp.Popen(['/bin/sh', '-c', sv.command], cwd=root, stdin=sp.PIPE,
                                      stdout=sp.PIPE, stderr=sp.DEVNULL) as task:
                            try:
                                ch.sendall(task.stdout.read(256))
                                with ch.makefile('rb') as incoming:
                                    task.stdin.write(incoming.readline(64))
                                task.stdin.close()
                                while part := task.stdout.read(65536):
                                    ch.sendall(part)
                                ch.send_exit_status(task.wait(timeout=3))
                            except (EOFError, OSError):
                                # Cancelling one SSH channel must not close the fixture transport.
                                if task.poll() is None:
                                    task.kill()
                            finally:
                                ch.close()
                        continue
                    if sv.command.startswith(b'/usr/bin/python3 -I -c ') and b'No mutation before the gateway' in sv.command:
                        with ch.makefile('rb') as incoming, sp.Popen(
                            ['/bin/sh', '-c', sv.command], cwd=root, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.PIPE
                        ) as task:
                            first = task.stdout.readline()
                            if first == b'READY\n':
                                ch.sendall(first)
                                task.stdin.write(incoming.read(1))
                            out, err = task.communicate(timeout=3)
                            ch.sendall(out)
                            ch.sendall_stderr(err)
                            ch.send_exit_status(task.returncode)
                            ch.close()
                        continue
                    if sv.command.startswith(b'/usr/bin/python3 -I -c ') and b'# Fixed chunk transport;' in sv.command:
                        with ch.makefile('rb') as incoming:
                            r = sp.run(['/bin/sh', '-c', sv.command], cwd=root, input=incoming.read(), capture_output=True, timeout=3)
                    else:
                        r = sp.run(['/bin/sh', '-c', sv.command], cwd=root, capture_output=True, timeout=3)
                    if lose_upload_reply.is_set() and sv.command.endswith(b' put 65536 70000'):
                        assert json.loads(r.stdout)['done']
                        lose_upload_reply.clear()
                    else:
                        ch.sendall(r.stdout)
                    ch.sendall_stderr(r.stderr)
                    ch.send_exit_status(r.returncode)
                    ch.shutdown_write()
                    ch.close()

            except (EOFError, OSError):
                pass
            finally:
                t.close()
    threading.Thread(target=serve, daemon=True).start()
    path = root / "带 空格'$字面量.txt"
    path.write_text('中文预览\n')
    long = root / 'long.txt'
    long.write_text('a'*12287+'中\n')
    config = root/'config.toml'
    aliases = [('correct','good','known'), ('wrong_key','good','wrong'), ('no_pin','good','empty'),('wrong_auth','bad','known')]
    with socket.socket() as free:
        free.bind(('127.0.0.1', 0))
        local_addr = f'127.0.0.1:{free.getsockname()[1]}'
    origin = 'http://' + local_addr
    secret = root / 'totp.seed'
    test_key(secret)
    config.write_text(f'listen="{local_addr}"\n[auth]\nprincipal="local-wire-owner"\npublic_origin="{origin}"\ntotp_secret_file="{secret}"\n'+''.join(f'[[hosts]]\nalias="{a}"\nrun_enabled=true\neditable_files=["{root}/allowed.txt"]\nupload_files=["{root}/receive.bin","{root}/empty.bin"]\ndownload_files=["{root}/send.bin"]\n[hosts.ssh]\naddress="127.0.0.1"\nport={port}\nuser="bench"\nidentity_file="{root/k}"\nknown_hosts_file="{root/h}"\n' for a,k,h in aliases))
    p = sp.Popen([binary], env=dict(os.environ, CLAUDE_SSH_CONFIG=str(config),RUST_LOG='info',NO_COLOR='1'), stdout=sp.PIPE)
    try:
        line = p.stdout.readline().decode()
        assert local_addr in line, line
        startup = int(time.time()) // 30
        url = origin + '/mcp'
        def call(name, principal='local-wire-owner', **args):
            data = json.dumps(dict(jsonrpc='2.0', id=1,method='tools/call',params=dict(name=name,arguments=args))).encode()
            headers = {'Content-Type':'application/json','Accept':'application/json, text/event-stream','MCP-Protocol-Version':'2025-11-25'}
            if principal:
                headers['x-claude-ssh-principal'] = principal
            req = urllib.request.Request(url,data,headers)
            with urllib.request.urlopen(req,timeout=28) as r:
                reply = json.load(r)
                if name == 'download':
                    return {'isError': 'error' in reply or reply.get('result', {}).get('isError', False)}
                return reply['result']
        def value(name, **kw):
            r = call(name, **kw)
            assert not r.get('isError'), r
            return r.get('structuredContent') or json.loads(r['content'][0]['text'])
        for principal in [None, 'wrong-principal']:
            try:
                call('hosts', principal=principal)
                raise AssertionError('missing/wrong identity accepted')
            except urllib.error.HTTPError as e:
                assert e.code == 401, e.code
        def checked(alias, pth, error=None):
            r = call('read', host=alias, path=str(pth))
            if error:
                assert r['isError'] and error in r['content'][0]['text'], r
            else:
                assert not r.get('isError'),r
                return r['structuredContent']
        assert len(call('hosts')['structuredContent']['hosts']) == 4 and not execs
        for a,error in [('wrong_key','指纹'),('no_pin','指纹'),('wrong_auth','公钥认证'),('missing_alias','未知主机')]:
            checked(a,path,error)
        assert not execs and not password_attempts
        before=len(connections)
        assert checked('correct',path)=={'text':'中文预览\n','truncated':False,'sha256':hashlib.sha256(path.read_bytes()).hexdigest()}
        assert not (root/'marker').exists()
        assert checked('correct',long)=={'text':'a'*12287,'truncated':True,'next_offset':12287}
        checked('correct',root/'missing','远端无此文件')
        checked('correct',root,'只支持读取普通文件')
        checked('correct','relative','绝对路径')
        assert call('read',host='correct',path=str(long),offset=12287)['structuredContent']=={'text':'中\n','truncated':False}
        assert len(connections)==before+1, connections
        print('one authentication transport for five reads; UTF-8 pagination OK')
        assert len(execs)==5 and not password_attempts
        assert value('run', host='correct', risk='green', argv=['/usr/bin/du', '-sh', '--', str(root)])['exit_code'] == 0
        result = value('run', host='correct', risk='green', argv=['/usr/bin/sha256sum', '--', str(path)])
        assert result['exit_code'] == 0 and hashlib.sha256(path.read_bytes()).hexdigest() in result['stdout']
        count = len(execs)
        denied = value('run', host='correct', risk='green', argv=['/usr/bin/rm', '--', str(path)])
        assert denied['reason'] == 'red_window_required' and len(execs) == count and path.is_file()
        assert call('download', host='correct', remotePath=str(path), localPath=str(root/'no-http-write'), code='000000')['isError']
        sub=root/'docs';sub.mkdir();(sub/'hello.md').write_text('第一行\nneedle中文\n')
        for mode,query in [('name','*.md'),('content','needle中文'),('content','no-such-content')]:
            result=call('search',host='correct',directory=str(sub),mode=mode,query=query)
            assert not result.get('isError'), result
            search_result=result.get('structuredContent') or json.loads(result['content'][0]['text']);assert not search_result['partial'],search_result
            assert len(search_result['hits'])==(0 if query=='no-such-content' else 1)
            if query=='needle中文':assert search_result['hits'][0]['line']==2
        assert len(connections)==before+1
        print('search glob, literal UTF-8 line, no match on existing transport OK')
        print('SSH wire: trusted/untrusted/missing pins, key-only auth, literal UTF-8 path, truncation, missing file, non-regular and relative path OK')
        before_exec = len(execs)
        marker = root / 'red-marker'
        script = dict(host='correct', risk='red', language='python', source=f'open({str(marker)!r}, "w").write("ok")')
        assert value('run', **script)['reason'] == 'red_window_required'
        assert len(execs) == before_exec and not marker.exists()
        def open_window():
            return value('totp', action='open', host='correct', summary='本地测试 <script>，回退：删除临时文件')
        first = open_window()
        second = open_window()
        wid = first['window_id']
        form = browser(origin, first['url'])
        assert '&lt;script&gt;' in form and '<script>' not in form
        assert wid not in first['url']
        assert value('run', **script, window_id=wid)['reason'] == 'red_window_required'
        assert len(execs) == before_exec and not marker.exists()
        assert value('run', **{**script, 'risk': 'green'})['reason'] == 'read_only_runtime_unavailable'
        browser(origin, first['url'], code(startup), expected=403)
        otp = next_code(startup)
        browser(origin, first['url'], otp, expected=403, origin_header='https://other.invalid')
        browser(origin, first['url'], otp)
        browser(origin, first['url'], expected=404)
        browser(origin, second['url'], otp, expected=403)
        status = value('totp', action='status', window_id=wid)
        assert status['state'] == 'active' and 0 < status['remaining_ms'] <= 300000
        assert len(execs) == before_exec and not marker.exists()
        assert value('run', **{**script, 'host': 'no_pin'}, window_id=wid)['reason'] == 'red_window_required'
        assert value('run', **script, window_id=wid)['exit_code'] == 0
        assert marker.read_text() == 'ok'
        editable=root/'allowed.txt';editable.write_bytes(b'one\r\ntwo\r\n');digest=checked('correct',editable)['sha256'];mode=editable.stat().st_mode
        def edit(pth,sha,**auth):return call('edit_file',host='correct',path=str(pth),old='two',new='three',sha256=sha,**auth)
        assert edit(path,digest)['isError']
        assert edit(editable,digest)['isError'] and editable.read_bytes()==b'one\r\ntwo\r\n'
        assert not edit(editable,digest,window_id=wid).get('isError')
        assert editable.read_bytes()==b'one\r\nthree\r\n' and editable.stat().st_mode==mode
        assert edit(editable,digest,window_id=wid)['isError'] and editable.read_bytes()==b'one\r\nthree\r\n'
        print('edit allowlist, compare-and-replace, CRLF, mode preservation and stale rejection OK')
        r = value('run', host='correct', risk='red', window_id=wid, language='python', source='import sys\nprint("中文")\nprint("stderr", file=sys.stderr)\nsys.exit(255)')
        assert (r['state'], r['exit_code'], r['stdout'], r['stderr']) == ('exited', 255, '中文\n', 'stderr\n'), r
        r = value('run', host='correct', risk='red', window_id=wid, language='python', source='import os, signal\nos.kill(os.getpid(), signal.SIGTERM)')
        assert (r['state'], r['signal']) == ('signaled', 15), r
        parts = ['', '空 格', "'", '$HOME', 'line\nnext']
        r = value('run', host='correct', risk='red', window_id=wid,
                  argv=['/usr/bin/python3', '-c', 'import sys, json; print(json.dumps(sys.argv[1:]))', *parts])
        assert r['exit_code'] == 0 and json.loads(r['stdout']) == parts, r
        r = value('run', host='correct', risk='red', window_id=wid, language='python', source='import os; os.write(1, b"a"*6143 + "中".encode() + b"z"*20000); os.write(2,b"err")')
        assert r['stdout'] == 'a' * 6143 and r['stdout_truncated'] and r['stderr'] == 'err', r['state']
        if Path('/usr/bin/node').is_file():
            r = value('run', host='correct', risk='red', window_id=wid, language='js', source='console.log("JS 中文"); console.error("short stderr");')
            assert (r['exit_code'], r['stdout'], r['stderr']) == (0, 'JS 中文\n', 'short stderr\n'), r
        else:
            r = value('run', host='correct', risk='red', window_id=wid, language='js', source='console.log("JS 中文");')
            assert (r['state'], r['reason']) == ('not_started', 'exec_failed'), r
            print('Node.js absent: tested missing-interpreter status, not JS success')
        occupied.set()
        r = value('run', **script, window_id=wid)
        assert (r['state'], r['reason']) == ('not_started', 'busy'), r
        occupied.clear()
        lost_terminal.set()
        count = len(execs)
        r = value('run', host='correct', risk='red', window_id=wid, language='python', source='print("ran")')
        assert r['state'] == 'unknown' and r['stdout'] == 'ran\n' and len(execs) == count + 1, r
        lost_terminal.clear()
        print('MCP auth and browser approval: identity, escaping/origin, no auto-run, replay, host scope, manual close OK')
        print('Managed protocol via test fixture: stdin, literal argv, stdout/stderr, exit 255, signal, UTF-8 truncation, busy and missing SSH exit status OK')
        if not Path('/run/systemd/system').is_dir():
            use_real_launcher.set()
            r = value('run', host='correct', risk='green', argv=['/usr/bin/id'], timeout_ms=4000)
            assert r['state'] == 'not_started' and r['reason'] == 'runtime_unavailable', r
            print('Real launcher without systemd: fails closed, marker absent')
            use_real_launcher.clear()
        count = len(connections)
        assert 'usage' not in value('hosts', host='correct')['hosts'][0]
        sampled = value('hosts', host='correct', sample=True)['hosts'][0]
        assert sampled['system']['kernel'] == os.uname().release
        assert sampled['usage']['mem_total_kb'] > 0 and len(connections) == count
        assert value('hosts', host='correct')['hosts'][0]['usage'] == sampled['usage']
        run = value('run', host='correct', risk='red', window_id=wid, language='python', source='print("中" * 6000, end="")')
        count = len(execs)
        page = value('read', output_id=run['output_id'])
        rest = value('read', output_id=run['output_id'], offset=page['next_offset'])
        assert page['text'] + rest['text'] == '中' * 6000 and not rest['partial'] and len(execs) == count
        print('HUD existing connection and cached output pagination OK')
        assert value('totp', action='close', window_id=wid)['state'] == 'closed_or_expired'
        marker.unlink()
        assert value('run', **script, window_id=wid)['reason'] == 'red_window_required' and not marker.exists()
        from stdio_wire import download_check
        exercised(value, root, origin, startup+2, execs, lose_upload_reply)
        download_check(binary, config, root)
    finally:
        p.terminate()
        p.wait(timeout=5)
        sk.close()


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='claude-ssh-wire-') as tmp:
        test(str(Path(sys.argv[1]).resolve()), Path(tmp))
