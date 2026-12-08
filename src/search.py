# Fixed remote literal search. No subprocess, symlink traversal or client code.
import fnmatch, json, os, stat, sys
root, mode, needle = sys.argv[1:]
if not os.path.isdir(root):
    sys.exit(45)
hits, incomplete, seen, consumed = [], False, 0, 0
budget = 8 * 1024 * 1024
hit_bytes = 2  # JSON array brackets.
class End(Exception): pass
def hit(path, line=None, snippet=None):
    global incomplete, hit_bytes
    item = {'path':path}
    if line is not None: item.update(line=line, snippet=snippet)
    try:
        item_bytes = len(json.dumps(item, ensure_ascii=False).encode())
    except UnicodeEncodeError:
        # A non-UTF-8 POSIX name cannot be represented as a JSON text path.
        incomplete = True
        return
    size = hit_bytes + item_bytes + (2 if hits else 0)
    if len(hits) >= 40 or size > 10000:
        incomplete = True
        raise End
    hits.append(item)
    hit_bytes = size
try:
    # scandir is lazy even for a single huge directory.
    def walk(directory,depth):
        global incomplete,seen,consumed
        if depth>24: incomplete=True; return
        try:
            with os.scandir(directory) as entries:
                for e in entries:
                    seen+=1
                    if seen>4000: incomplete=True; raise End
                    try:
                        if e.is_symlink(): continue
                        if e.is_dir(follow_symlinks=False):
                            if mode=='name' and fnmatch.fnmatchcase(e.name,needle): hit(e.path)
                            walk(e.path,depth+1); continue
                        if not e.is_file(follow_symlinks=False): continue
                        if mode=='name':
                            if fnmatch.fnmatchcase(e.name,needle): hit(e.path)
                            continue
                        fd=os.open(e.path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_NOCTTY)
                        with os.fdopen(fd,'rb') as f:
                            if not stat.S_ISREG(os.fstat(fd).st_mode): continue
                            block=f.read(min(262145,budget-consumed));consumed+=len(block)
                            if len(block)>262144: incomplete=True; block=block[:262144]
                            if b'\0' not in block:
                                for n,line in enumerate(block.splitlines(),1):
                                    s=line.decode('utf-8',errors='replace');i=s.find(needle)
                                    if i>=0:hit(e.path,n,s[max(0,i-60):i+180])
                            if consumed>=budget: incomplete=True;raise End
                    except OSError: incomplete=True
        except OSError: incomplete=True
    walk(root,0)
except End: pass
print(json.dumps({'hits':hits,'partial':incomplete},ensure_ascii=False))
