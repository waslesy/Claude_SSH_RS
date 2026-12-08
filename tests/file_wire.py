"""HTTP/file integration checks called by the OpenSSH fixture. No real device implied."""
import hashlib
import http.cookiejar
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from managed_fixture import code


def exercised(value, root, origin, last_step, execs, lose_upload_reply):
    web = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def send(url, method='GET', data=None, headers=None, expected=200):
        req = urllib.request.Request(url, data, headers or {}, method=method)
        try:
            with web.open(req, timeout=15) as r:
                assert r.status == expected, (r.status, expected)
                return r.read(), r.headers
        except urllib.error.HTTPError as e:
            assert e.code == expected, (e.code, expected, e.read())
            return e.read(), e.headers
    def issue(direction, path):
        ticket = value('transfer', host='correct', direction=direction, path=str(path))
        assert ticket['state'] == 'pending'
        return ticket
    def unlock(ticket, at):
        url = ticket['url']
        send(url)  # preview must not consume
        send(url, 'POST', urllib.parse.urlencode({'password':ticket['password'],'code':code(at)}).encode(), {'Origin':origin,'Content-Type':'application/x-www-form-urlencoded'})
        return url
    def fresh(direction, path):
        nonlocal last_step
        ticket = issue(direction, path)
        # All approvals share the same replay guard. Wait until the next unused step
        # enters the server's +1 window, then account for any wall-clock advance.
        while int(time.time()) // 30 < last_step:
            time.sleep(.05)
        n = max(int(time.time()) // 30, last_step + 1)
        url = unlock(ticket, n)
        last_step = n
        return url

    def fingerprint_of(data):
        return hashlib.sha256(b''.join(hashlib.sha256(data[n:n+65536]).digest()
                                       for n in range(0, len(data), 65536))).hexdigest()
    original = os.urandom(65536 + 4464)
    fingerprint = fingerprint_of(original)
    # Same total as the real file, different content: the only way a stray binding shows up.
    stray = os.urandom(len(original))
    stray_fp = fingerprint_of(stray)
    assert stray_fp != fingerprint
    total = len(original)
    dest = root / 'receive.bin'
    u = fresh('upload', dest)
    assert not dest.exists()
    # A rejection must not execute SSH or bind this ticket to A's identity.
    before_exec = len(execs)
    assert json.loads(send(u+'offset')[0]) == {'offset': 0}
    late = send(u+'data','PUT',stray[65536:],{'Origin':origin,'Upload-Offset':'65536',
        'Upload-Length':str(total),'Upload-Identity':stray_fp},409)[0]
    assert json.loads(late) == {'error':'offset_conflict','offset':0}
    rejected = send(u+'data','PUT',stray[:1000],{'Origin':origin,'Upload-Offset':'0',
        'Upload-Length':str(total),'Upload-Identity':stray_fp},400)[0]
    assert json.loads(rejected)['error']=='invalid_chunk'
    assert len(execs) == before_exec
    assert not dest.exists()
    def put(at, content, expected=200):
        return send(u+'data','PUT',content,{'Origin':origin,'Upload-Offset':str(at),
            'Upload-Length':str(total),'Upload-Identity':fingerprint},expected)[0]
    assert json.loads(put(0,original[:65536]))['offset']==65536
    assert not dest.exists()
    assert json.loads(send(u+'offset')[0])['offset']==65536
    put(0,original[:65536],409)
    put(65536,original[65536:-1],400)
    put(total+1,b'',400)
    assert not dest.exists()
    lose_upload_reply.set()
    assert json.loads(put(65536,original[65536:],502))['error'] == 'unknown_check_offset'
    assert not lose_upload_reply.is_set()
    assert hashlib.sha256(dest.read_bytes()).digest()==hashlib.sha256(original).digest()
    assert json.loads(send(u+'offset')[0]) == {'done': True, 'identity': fingerprint}
    assert not list(root.glob('.claude-ssh-*.part*'))
    src = root / 'send.bin'
    src.write_bytes(original)
    d = fresh('download', src)
    full, hdr = send(d+'data')
    assert full==original
    suffix, _ = send(d+'data',headers={'Range':'bytes=65536-','If-Range':hdr['ETag']},expected=206)
    assert original[:65536]+suffix==original
    src.write_bytes(b'changed')
    new, _ = send(d+'data',headers={'Range':'bytes=65536-','If-Range':hdr['ETag']})
    assert new==b'changed'
    # An abandoned reader must release the ticket even with an SSH stream in flight.
    src.write_bytes(os.urandom(16 * 1024 * 1024))
    with web.open(d+'data', timeout=15) as slow:
        assert slow.read(1024)
        try:
            web.open(d+'data', timeout=4)
            raise AssertionError('concurrent stream unexpectedly admitted for same ticket')
        except urllib.error.HTTPError as e:
            assert e.code == 409
        etag = slow.headers['ETag']
    until = time.monotonic() + 5
    resume = urllib.request.Request(d+'data', headers={'Range':'bytes=1024-2047','If-Range':etag})
    while True:
        try:
            with web.open(resume, timeout=10) as resumed:
                assert resumed.status == 206
                with src.open('rb') as local:
                    local.seek(1024)
                    assert resumed.read() == local.read(1024)
            break
        except urllib.error.HTTPError as e:
            assert e.code == 409 and time.monotonic() < until
            time.sleep(.05)
    print('Web slow client: same-ticket concurrency rejected, disconnect releases grant, exact bytes resume')
    # Empty file: one zero-length chunk is the only legal shape, and it must commit.
    empty = root / 'empty.bin'
    eu = fresh('upload', empty)
    empty_fp = hashlib.sha256(b'').hexdigest()
    def eput(at, declared, content, expected=200):
        return send(eu+'data','PUT',content,{'Origin':origin,'Upload-Offset':str(at),
            'Upload-Length':str(declared),'Upload-Identity':empty_fp},expected)[0]
    assert json.loads(eput(0,0,b''))['done']
    assert empty.exists() and empty.stat().st_size==0
    print('Transfer via real SSH and local HTTP client: resume offset, no premature commit, duplicate chunk rejection, destination SHA-256, Range/If-Range OK, gateway short-chunk rejection before binding and SSH, equal-total upload after rejection, one-byte-short tail, offset beyond total, empty file OK')
