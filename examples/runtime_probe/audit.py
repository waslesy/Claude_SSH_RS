import hashlib, json, pathlib, tomllib
raw = pathlib.Path('Cargo.lock').read_bytes()
print(json.dumps({'packages': len(tomllib.loads(raw.decode())['package']), 'sha256': hashlib.sha256(raw).hexdigest()}))
