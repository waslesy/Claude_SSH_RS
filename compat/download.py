import json, os, stat, sys

path = sys.argv[1]
# Pin each directory before resolving its child; reject symlinks throughout.
flags_dir = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
parent = os.open('/', flags_dir)
for component in path.split('/')[1:-1]:
    if component in ('', '.', '..'):
        sys.exit(1)
    child = os.open(component, flags_dir, dir_fd=parent)
    os.close(parent)
    parent = child
name = os.path.basename(path)
flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY

def version(s):
    return ':'.join(map(str, (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)))

with os.fdopen(os.open(name, flags, dir_fd=parent), 'rb') as source:
    s = os.fstat(source.fileno())
    if not stat.S_ISREG(s.st_mode):
        sys.exit(1)
    tag = version(s)
    header = json.dumps({'total': s.st_size, 'version': tag}).encode()
    assert len(header) <= 256
    out = sys.stdout.buffer
    out.write(header.ljust(256))
    out.flush()
    start, end = map(int, sys.stdin.buffer.readline(64).split())
    if not 0 <= start <= end <= s.st_size:
        sys.exit(1)
    def check_version():
        if (version(os.fstat(source.fileno())) != tag or
                version(os.stat(name, dir_fd=parent, follow_symlinks=False)) != tag):
            sys.exit(1)

    check_version()
    source.seek(start)
    while start < end:
        chunk = source.read(min(65536, end - start))
        if not chunk:
            sys.exit(1)
        check_version()
        out.write(chunk)
        start += len(chunk)
    out.flush()
    check_version()
