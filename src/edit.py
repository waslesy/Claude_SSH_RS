# Compare-and-replace one UTF-8 file; require an exact caller-supplied preimage digest.
import hashlib, json, os, stat, sys, tempfile
path, digest, old, new = sys.argv[1:]
try:
    if os.path.realpath(path)!=path:sys.exit(44)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_NOCTTY)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or st.st_mode & 0o7000 or st.st_size>1048576 or os.listxattr(fd):sys.exit(44)
        with os.fdopen(fd,'rb',closefd=False) as f:original=f.read(1048577)
        if len(original)>1048576:sys.exit(44)
        if hashlib.sha256(original).hexdigest()!=digest:sys.exit(46)
        text=original.decode('utf-8');start=text.find(old)
        if start<0 or text.find(old,start+1)>=0:sys.exit(47)
        result=(text[:start]+new+text[start+len(old):]).encode('utf-8')
        line=text.count('\n',0,start)+1
            # No mutation before the gateway rechecks the window and sends GO.
        print('READY', flush=True)
        if sys.stdin.buffer.read(1) != b'\x01':
            sys.exit(48)
        if result!=original:
            tmp_fd,tmp=tempfile.mkstemp(dir=os.path.dirname(path),prefix='.claude-edit-')
            try:
                with os.fdopen(tmp_fd,'wb') as f:
                    f.write(result);f.flush();os.fchown(f.fileno(),st.st_uid,st.st_gid);os.fchmod(f.fileno(),stat.S_IMODE(st.st_mode));os.fsync(f.fileno())
                now=os.stat(path,follow_symlinks=False)
                if (st.st_dev,st.st_ino,st.st_ctime_ns)!=(now.st_dev,now.st_ino,now.st_ctime_ns):sys.exit(46)
                os.replace(tmp,path)
            finally:
                try: os.unlink(tmp)
                except FileNotFoundError: pass
        print(json.dumps({'line':line,'changed':result!=original,'sha256':hashlib.sha256(result).hexdigest()}))
    finally:os.close(fd)
except FileNotFoundError:sys.exit(40)
except PermissionError:sys.exit(41)
except (UnicodeError,OSError):sys.exit(42)
