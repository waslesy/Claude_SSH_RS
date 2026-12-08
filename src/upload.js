const file = document.getElementById('file');
const button = document.getElementById('send');
const result = document.getElementById('result');
const block = 65536;
async function fingerprint(f) {
    // Hash fixed blocks one at a time; hold only their hashes, not the entire file.
    const hashes = new Uint8Array(Math.ceil(f.size / block) * 32);
    for (let at = 0; at < f.size; at += block) {
        const hash = await crypto.subtle.digest('SHA-256', await f.slice(at, at + block).arrayBuffer());
        hashes.set(new Uint8Array(hash), at / block * 32);
    }
    return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', hashes)), b => b.toString(16).padStart(2, '0')).join('');
}
button.addEventListener('click', async () => {
    const f = file.files[0];
    if (!f) { result.textContent = '请先选择文件'; return; }
    if (f.size > 256 * 1024 * 1024) { result.textContent = '单文件上限 256 MiB'; return; }
    button.disabled = true;
    try {
        result.textContent = '核对文件指纹…';
        const identity = await fingerprint(f);
        const r = await fetch('offset', {cache:'no-store'});
        if (!r.ok) throw new Error('未取得远端偏移');
        let {offset, done, identity: committedIdentity} = await r.json();
        if (done) {
            if (committedIdentity !== identity) {
                result.textContent = '该票据已提交其他文件';
                return;
            }
            result.textContent = '远端已确认提交'; return;
        }
        if (!Number.isSafeInteger(offset) || offset < 0 || offset > f.size) throw new Error('偏移不匹配');
        while (!done) {
            const next = Math.min(offset + block, f.size);
            const reply = await fetch('data', {method:'PUT', headers:{'Upload-Offset': String(offset), 'Upload-Length': String(f.size), 'Upload-Identity': identity}, body: f.slice(offset, next)});
            const v = await reply.json();
            if (!reply.ok || v.offset !== next || (next === f.size && v.done !== true)) throw new Error(v.error || '提交未确认');
            offset = next; done = v.done === true;
            result.textContent = done ? '远端已确认提交' : `${offset} / ${f.size} 字节`;
        }
    } catch (e) { result.textContent = `上传未确认：${e.message}。检查状态后可继续。`; }
    finally { button.disabled = false; }
});
