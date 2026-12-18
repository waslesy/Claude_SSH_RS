# Fixed read-only worker. Paths are data, never shell fragments. No file-content cache.
import os, select, stat, struct, sys
src, dst = sys.stdin.buffer, sys.stdout.buffer
def read_exact(n):
    data = bytearray()
    while len(data) < n:
        part = src.read(n-len(data))
        if not part: break
        data.extend(part)
    return bytes(data)

idle_seconds = int(sys.argv[1])
while select.select([src], [], [], idle_seconds)[0]:
    header = read_exact(20)
    if not header:
        break
    ident, offset, count, size = struct.unpack('>QQHH', header)
    if not (0 < size <= 4096 and 0 < count <= 12288 and offset < 2**63):
        break
    path = read_exact(size)
    if len(path) != size or not path.startswith(b'/') or b'\0' in path:
        break
    data, status = b'', 0
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            status = 44
        else:
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY
            if path == b'/usr/lib/os-release':
                flags |= os.O_NOFOLLOW
            with os.fdopen(os.open(path, flags), 'rb') as f:
                if stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                    f.seek(offset)
                    data = f.read(count + 1)
                else:
                    status = 44
    except FileNotFoundError:
        status = 40
    except PermissionError:
        status = 41
    except OSError:
        status = 42
    dst.write(struct.pack('>4sQBH', b'CSR1', ident, status, len(data)) + data)
    dst.flush()
