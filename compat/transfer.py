# Fixed chunk transport; arguments are passed as literal data by the gateway.
import errno, signal, struct, hashlib, fcntl, json, os, stat, sys

path, ticket, mode, *args = sys.argv[1:]
name = os.path.basename(path)
# Pin each directory before resolving its child; reject symlinks throughout.
flags_dir = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
def open_parent():
    parent = os.open('/', flags_dir)
    for component in path.split('/')[1:-1]:
        if component in ('', '.', '..'):
            sys.exit(1)
        try:
            child = os.open(component, flags_dir, dir_fd=parent)
        finally:
            os.close(parent)
        parent = child
    return parent

part = '.claude-ssh-' + ticket + '.part'
receipt = part + '.done'
flags = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY

def regular(fd):
    s = os.fstat(fd)
    if not stat.S_ISREG(s.st_mode):
        raise ValueError('not a regular file')
    return s

def published(staged):
    if staged.st_nlink < 2:
        return False
    try:
        dest = os.stat(name, dir_fd=parent, follow_symlinks=False)
        return os.path.samestat(staged, dest)
    except FileNotFoundError:
        return False

def has_receipt():
    try:
        receipt_stat = os.stat(receipt, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return False
    if not stat.S_ISREG(receipt_stat.st_mode) or receipt_stat.st_size:
        raise ValueError('invalid receipt')
    return True

def remove(entry):
    try:
        os.unlink(entry, dir_fd=parent)
    except FileNotFoundError:
        pass

def emit(**kw):
    reply = json.dumps(kw).encode()
    if mode == 'stream':
        if len(reply) > 256:
            sys.exit(1)
        reply = reply.ljust(256)
    sys.stdout.buffer.write(reply)
    sys.stdout.buffer.flush()

def sync_parent():
    directory = os.open('.', os.O_RDONLY | os.O_DIRECTORY, dir_fd=parent)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)

def preflight():
    try:
        target = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        if not os.access('.', os.W_OK | os.X_OK, dir_fd=parent, effective_ids=True):
            raise PermissionError(errno.EACCES, 'permission denied')
        return
    if stat.S_ISDIR(target.st_mode):
        raise IsADirectoryError(errno.EISDIR, 'directory')
    raise FileExistsError(errno.EEXIST, 'exists')

def fingerprint(f):
    digest = hashlib.sha256()
    f.seek(0)
    while block := f.read(65536):
        digest.update(hashlib.sha256(block).digest())
    return digest.hexdigest()

def request(op, offset=0, data=b''):
    global parent
    parent = None
    linked = False
    try:
        parent = open_parent()
        if op == 'clean':
            remove(part)
            remove(receipt)
            emit(done=True)
        elif has_receipt():
            if op == 'put':
                emit(offset=total, done=True)
            else:
                emit(done=True)
        elif op == 'status':
            try:
                with os.fdopen(os.open(part, os.O_RDONLY | flags, dir_fd=parent),'rb') as f:
                    fcntl.flock(f.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
                    staged = regular(f.fileno())
                    if published(staged):
                        emit(offset=staged.st_size, done=True)
                    else:
                        preflight()
                        os.fsync(f.fileno())
                        emit(offset=staged.st_size, persisted=staged.st_size)
            except FileNotFoundError:
                # Publication can finish between the receipt lookup and opening the stage.
                if has_receipt():
                    emit(done=True)
                else:
                    preflight()
                    emit(offset=0)
        elif op == 'put':
            if offset == 0:
                preflight()
            fd = os.open(part, os.O_RDWR | flags | (os.O_CREAT if offset == 0 else 0), 0o600, dir_fd=parent)
            with os.fdopen(fd, 'r+b', buffering=0) as f:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                s = regular(fd)
                if offset == 0 and has_receipt():
                    emit(offset=total, done=True)
                elif published(s):
                    if s.st_size != total:
                        raise ValueError('published file size changed')
                    emit(offset=total, done=True)
                elif s.st_size != offset:
                    emit(error='offset_conflict', offset=s.st_size)
                else:
                    if s.st_nlink != 1:
                        raise ValueError("unexpected stage links")
                    preflight()
                    f.seek(offset)
                    view = memoryview(data)
                    while view:
                        n = f.write(view)
                        if not n:
                            raise OSError('short write')
                        view = view[n:]
                    f.flush()
                    os.fsync(fd)
                    at = offset + len(data)
                    if at == total:
                        before = regular(fd)
                        digest = fingerprint(f)
                        after = regular(fd)
                        if (before.st_size != total or before.st_ctime_ns != after.st_ctime_ns or
                                after.st_nlink != 1 or not os.path.samestat(after, os.stat(
                                    part, dir_fd=parent, follow_symlinks=False))):
                            raise ValueError('stage changed')
                        if digest != identity.lower():
                            # No publication. Discard only this ticket's bad stage under lock.
                            remove(part)
                            emit(error='checksum_mismatch', offset=0, persisted=0)
                            sys.exit(0)
                        os.link(part, name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
                        linked = True
                        sync_parent()
                        # Record this ticket's successful link before dropping the staging name.
                        os.close(os.open(receipt, os.O_WRONLY | os.O_CREAT | os.O_EXCL | flags,
                                         0o600, dir_fd=parent))
                        sync_parent()
                        remove(part)
                    emit(offset=at, persisted=at, done=at == total)
    except OSError as e:
        if linked:
            # Link succeeded; never report failure to publish or blindly retry.
            emit(error='unknown_check_offset')
        else:
            codes = {errno.EISDIR: 'destination_directory', errno.EEXIST: 'destination_exists',
                     errno.EACCES: 'permission_denied', errno.EPERM: 'permission_denied',
                     errno.EROFS: 'permission_denied', errno.EAGAIN: 'busy',
                     errno.ENOSPC: 'storage_full', errno.EDQUOT: 'storage_full'}
            if e.errno in (errno.ENOENT, errno.ENOTDIR):
                emit(error='invalid_parent' if parent is None else 'stage_missing')
            else:
                emit(error=codes.get(e.errno, 'remote_file_error'))
    except ValueError:
        emit(error='remote_file_error')
    finally:
        if parent is not None:
            os.close(parent)

if mode == 'stream':
    identity, length = args
    total = int(length)
    while True:
        signal.alarm(60)
        header = sys.stdin.buffer.read(12)
        if not header:
            break
        if len(header) != 12:
            sys.exit(1)
        offset, size = struct.unpack('!QI', header)
        if not (offset <= total <= 1024 * 1024**2 and
                size <= min(4194304,total-offset) and
                (size == total-offset or size == 65536 or (size >= 262144 and size % 65536 == 0))):
            sys.exit(1)
        data = sys.stdin.buffer.read(size)
        if len(data) != size:
            sys.exit(1)
        signal.alarm(0)
        request('put', offset, data)
        if offset + size == total:
            break
elif mode in ('status', 'clean'):
    request(mode)
else:
    sys.exit(1)
