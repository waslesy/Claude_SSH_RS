try:
    path = sys.argv[1]
    if sys.argv[4] == "1":
        fd = public_open(path)
    else:
        if not stat.S_ISREG(os.stat(path).st_mode):
            sys.exit(44)
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOCTTY)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        sys.exit(44)
    with os.fdopen(fd, 'rb') as f:
        f.seek(int(sys.argv[2]))
        if sys.argv[5] == '1':
            import hashlib
            before = os.fstat(fd)
            data = f.read(1048577)
            after = os.fstat(fd)
            if (before.st_ctime_ns != after.st_ctime_ns or before.st_size != after.st_size
                    or not os.path.samestat(after, os.stat(path))):
                sys.exit(46)
            if len(data) <= 1048576:
                sys.stdout.buffer.write(b'1' + hashlib.sha256(data).digest())
            else:
                sys.stdout.buffer.write(b'0')
            sys.stdout.buffer.write(data[:int(sys.argv[3])+1])
        else:
            sys.stdout.buffer.write(f.read(int(sys.argv[3])+1))
except FileNotFoundError:
    sys.exit(40)
except PermissionError:
    sys.exit(41)
except OSError:
    sys.exit(42)
