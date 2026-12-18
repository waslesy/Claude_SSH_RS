# Fixed chunk transport; arguments are passed as literal data by the gateway.
import hashlib, fcntl, json, os, stat, sys

path, ticket, mode, *args = sys.argv[1:]
name = os.path.basename(path)
# Pin each directory before resolving its child; reject symlinks throughout.
flags_dir = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW
def open_parent():
    parent = os.open('/', flags_dir)
    for component in path.split('/')[1:-1]:
        if component in ('', '.', '..'):
            sys.exit(1)
        child = os.open(component, flags_dir, dir_fd=parent)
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
    print(json.dumps(kw))

def preflight():
    try:
        target = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        if not os.access('.', os.W_OK | os.X_OK, dir_fd=parent, effective_ids=True):
            raise PermissionError()
        return
    if stat.S_ISDIR(target.st_mode):
        raise IsADirectoryError()
    raise FileExistsError()

def fingerprint(f):
    digest = hashlib.sha256()
    f.seek(0)
    while block := f.read(65536):
        digest.update(hashlib.sha256(block).digest())
    return digest.hexdigest()

parent = None
try:
    parent = open_parent()
    if mode == 'put':
        identity, start, length = args
        offset, total = int(start), int(length)
        data = sys.stdin.buffer.read(65537)
        if not 0 <= offset <= total or len(data) != min(65536, total-offset):
            raise ValueError('incomplete or invalid chunk')

    if mode == 'clean':
        remove(part)
        remove(receipt)
        emit(done=True)
    elif has_receipt():
        if mode == 'put':
            emit(offset=total, done=True)
        else:
            emit(done=True)
    elif mode == 'status':
        try:
            with os.fdopen(os.open(part, os.O_RDONLY | flags, dir_fd=parent),'rb') as f:
                fcntl.flock(f.fileno(), fcntl.LOCK_SH | fcntl.LOCK_NB)
                staged = regular(f.fileno())
                if published(staged):
                    emit(offset=staged.st_size, done=True)
                else:
                    preflight()
                    emit(offset=staged.st_size)
        except FileNotFoundError:
            # Publication can finish between the receipt lookup and opening the stage.
            if has_receipt():
                emit(done=True)
            else:
                preflight()
                emit(offset=0)
    elif mode == 'put':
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
                    if regular(fd).st_size != total or fingerprint(f) != identity.lower():
                        emit(error='checksum_mismatch')
                        sys.exit(0)
                    os.link(part, name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
                    # Record this ticket's successful link before dropping the staging name.
                    os.close(os.open(receipt, os.O_WRONLY | os.O_CREAT | os.O_EXCL | flags,
                                     0o600, dir_fd=parent))
                    remove(part)
                emit(offset=at, done=at == total)
except IsADirectoryError:
    emit(error='destination_directory')
except (FileNotFoundError, NotADirectoryError):
    emit(error='invalid_parent' if parent is None else 'stage_missing')
except PermissionError:
    emit(error='permission_denied')
except BlockingIOError:
    emit(error='busy')
except FileExistsError:
    emit(error='destination_exists')
except (OSError, ValueError):
    emit(error='remote_file_error')
finally:
    if parent is not None:
        os.close(parent)
