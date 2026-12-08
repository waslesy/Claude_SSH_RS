const raw = require('node:fs').readFileSync('Cargo.lock');
console.log(JSON.stringify({packages: (raw.toString().match(/^\[\[package\]\]$/gm) || []).length, sha256: require('node:crypto').createHash('sha256').update(raw).digest('hex')}));
