const file = document.getElementById('file');
const button = document.getElementById('send');
const result = document.getElementById('result');
const block = 65536;
// Hash boundaries never depend on the transport batch. Target one second per ACK.
function initialBatch(bytes) {
    return block * (bytes <= 8 * 1024 ** 2 ? 8 : bytes <= 64 * 1024 ** 2 ? 16 : 32);
}
function nextBatch(bytes, elapsed, ceiling) {
    const estimate = bytes * 1000 / Math.max(elapsed, 1);
    const aligned = Math.round((bytes + estimate) / (2 * block)) * block;
    return Math.min(ceiling, Math.max(4 * block, aligned));
}
async function fingerprint(f) {
    // Hash fixed blocks one at a time; hold only their hashes, not the entire file.
    const hashes = new Uint8Array(Math.ceil(f.size / block) * 32);
    // One Blob read per 4 MiB; the fingerprint still uses 64 KiB blocks.
    const span = 64 * block;
    for (let at = 0; at < f.size; at += span) {
        const bytes = new Uint8Array(await f.slice(at, at + span).arrayBuffer());
        for (let pos = 0; pos < bytes.length; pos += block) {
            const hash = await crypto.subtle.digest('SHA-256', bytes.subarray(pos, pos + block));
            hashes.set(new Uint8Array(hash), (at + pos) / block * 32);
        }
        result.textContent = `核对文件指纹… ${at + bytes.length} / ${f.size} 字节`;
    }
    return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', hashes)), b => b.toString(16).padStart(2, '0')).join('');
}
const messages = {
    destination_exists: '目标已存在，不会覆盖。请换用不存在的文件路径',
    destination_directory: '目标是目录，请指定完整文件名',
    invalid_parent: '父目录不存在或路径不可用', permission_denied: '目标目录权限不足',
    expired: '票据已失效或网关已重启，请重新申请', busy: '传输繁忙，请稍后查询状态',
    different_file: '该票据已绑定其他文件', checksum_mismatch: '远端校验失败，未发布。已清除错误暂存，请重新选择原文件重传',
    storage_full: '远端磁盘空间或配额不足，释放空间后查询进度',
    origin: '请求来源不匹配', stage_missing: '暂存文件已丢失', invalid_receipt: '远端回执不一致',
};
async function request(url, options) {
    let r, v;
    try {
        r = await fetch(url, options);
        if (r.status !== 413) v = await r.json();
    } catch {
        throw new Error('网关未返回有效回执', {cause: 'unknown'});
    }
    if (r.status === 413) throw new Error('请求正文超出限制', {cause:'too_large'});
    if (!r.ok) {
        const uncertain = v.error === 'unknown_check_offset' || v.error === 'offset_conflict';
        throw new Error(messages[v.error] || v.error || `HTTP ${r.status}`, {cause: uncertain ? 'unknown' : 'stop'});
    }
    return v;
}
const statusOf = () => request('offset', {cache:'no-store'});
button.addEventListener('click', async () => {
    const f = file.files[0];
    if (!f) { result.textContent = '请先选择文件'; return; }
    if (!Number.isSafeInteger(f.size)) { result.textContent = '文件大小超出浏览器精确表示范围'; return; }
    button.disabled = true;
    try {
        result.textContent = '检查远端路径…';
        let state = await statusOf();
        result.textContent = '核对文件指纹…';
        const identity = await fingerprint(f);
        let checks = 0;
        let ceiling = 64 * block;
        let batch = initialBatch(f.size);
        let firstStatus = true;
        for (;;) {
            const {offset, done} = state;
            if (!Number.isSafeInteger(offset) || offset < 0 || offset > f.size ||
                (state.total !== undefined && state.total !== f.size)) throw new Error('远端长度不匹配');
            if (state.identity !== undefined && state.identity !== identity) throw new Error(messages.different_file);
            if (done === true) {
                if (offset !== f.size || state.total !== f.size || state.identity !== identity ||
                    state.algorithm !== 'sha256-of-sha256-64k') throw new Error(messages.invalid_receipt);
                result.textContent = `远端已校验并提交 ${offset} 字节`; return;
            }
            if (offset === f.size && state.identity !== undefined && state.persisted === offset) {
                if (!firstStatus || !confirm('已收齐，远端尚未发布。重新校验暂存内容并尝试发布？不会覆盖已有文件。')) {
                    result.textContent = '已收齐但未确认发布，请再次点击上传核对状态'; return;
                }
            }
            firstStatus = false;
            result.textContent = `${offset} / ${f.size} 字节`;
            const next = Math.min(offset + batch, f.size);
            try {
                const start = performance.now();
                state = await request('data', {method:'PUT', headers:{'Upload-Offset': String(offset), 'Upload-Length': String(f.size), 'Upload-Identity': identity}, body: f.slice(offset, next)});
                if (state.offset !== next || state.persisted !== next || state.done !== (next === f.size)) throw new Error(messages.invalid_receipt);
                if (!state.done) batch = nextBatch(next - offset, performance.now() - start, ceiling);
            } catch (error) {
                // A proxy can reject a large body before the gateway sees it.
                // Query first; never replay a possibly published final frame.
                if (error.cause === 'too_large' && next - offset > 4 * block) {
                    ceiling = Math.max(4 * block, Math.floor((next - offset) / (2 * block)) * block);
                    batch = ceiling;
                    state = await statusOf();
                    if (state.offset < offset) throw new Error(messages.invalid_receipt);
                    continue;
                }
                if (error.cause !== 'unknown' || checks >= 2) throw error;
                await new Promise(resolve => setTimeout(resolve, 300 * ++checks));
                state = await statusOf();
                batch = 4 * block;
                if (!state.done && state.offset <= offset) throw new Error('进度未确认，已停止，未自动重发');
            }
        }
    } catch (e) { result.textContent = `上传未确认：${e.message}`; }
    finally { button.disabled = false; }
});
