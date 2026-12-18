# Only use for operator-approved public trees. Pin each component before opening children.
def public_component(name):
    name = name.lower()
    return (not name.startswith('.') and name not in ('secrets', 'credentials', 'shadow', 'private', 'keys')
            and not name.startswith(('id_', 'auth.log', 'secure', 'btmp', 'wtmp'))
            and not name.endswith(('.pem', '.key', '.p12', '.pfx', '.kdbx', '.env')))


def public_regular(st):
    return stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and bool(st.st_mode & stat.S_IROTH)


def public_open(path, directory=False):
    parts = os.fsdecode(path).split('/')[1:]
    if not parts or not all(public_component(part) and part for part in parts):
        raise PermissionError('public path denied')
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    fd = os.open('/', flags | os.O_DIRECTORY)
    try:
        for index, part in enumerate(parts):
            is_dir = directory or index < len(parts)-1
            child = os.open(part, flags | (os.O_DIRECTORY if is_dir else 0), dir_fd=fd)
            os.close(fd)
            fd = child
            st = os.fstat(fd)
            if is_dir and not (st.st_mode & stat.S_IXOTH) or not is_dir and not public_regular(st):
                raise PermissionError('public path denied')
        result, fd = fd, -1
        return result
    finally:
        if fd >= 0:
            os.close(fd)
