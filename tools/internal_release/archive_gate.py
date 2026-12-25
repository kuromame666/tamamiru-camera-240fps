"""Local tree fingerprint and offline export planning; deliberately no uploader."""
import hashlib,os,pathlib,stat,time,plistlib,re,copy,sys,ctypes
from upload_policy_model import Reject,need

# Content/mode/identity digest, not a claim of filesystem immutability.
# On Darwin use fd-native xattr APIs (Python os.listxattr is not universally available).
# Reject resource forks outright; hash every other attribute twice per inode.
# The isolated runner is still the trust boundary, not an adversarial OS.
def metadata(fd):
    if sys.platform=="darwin":
        lib=ctypes.CDLL(None,use_errno=True)
        lf=lib.flistxattr;lf.argtypes=[ctypes.c_int,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int];lf.restype=ctypes.c_ssize_t
        gf=lib.fgetxattr;gf.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_uint32,ctypes.c_int];gf.restype=ctypes.c_ssize_t
        n=lf(fd,None,0,0);need(0<=n<=65536)
        buf=ctypes.create_string_buffer(max(1,n))
        need(lf(fd,buf,n,0)==n)
        raw=buf.raw[:n];need(not raw or raw.endswith(b"\0"))
        names=raw[:-1].split(b"\0") if raw else []
        need(len(names)==len(set(names)) and all(names))
        def get(name):
            size=gf(fd,name,None,0,0,0);need(0<=size<=1048576)
            b=ctypes.create_string_buffer(max(1,size));need(gf(fd,name,b,size,0,0)==size)
            return b.raw[:size]
    else:
        # Linux PC-only equivalent; not a substitute for native Darwin test.
        names=[os.fsencode(n) for n in os.listxattr(fd)]
        def get(name):return os.getxattr(fd,name)
    need(len(names)<=128 and b"com.apple.ResourceFork" not in names)
    out=[]
    for name in sorted(names):
        value=get(name);need(len(value)<=1048576)
        out.append((name,len(value),hashlib.sha256(value).digest()))
    return tuple(out)

def fingerprint(root,seconds=10):
    root=pathlib.Path(root)
    need(root.is_absolute() and root.resolve()==root and not root.is_symlink())
    need(type(seconds) in (int,float) and 0<seconds<=10)
    end=time.monotonic()+seconds
    h=hashlib.sha256()
    def budget():need(time.monotonic()<end)
    def put(b):
        h.update(len(b).to_bytes(8,"big"));h.update(b)
    def state(s):
        return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
    def walk(fd,rel,a):
        budget()
        need(state(os.fstat(fd))==state(a))
        put(os.fsencode(rel));put(str(state(a)).encode())
        attrs=metadata(fd)
        for name,size,digest in attrs:put(name);put(str(size).encode());put(digest)
        put(b"END_XATTR")
        if stat.S_ISDIR(a.st_mode):
            for name in sorted(os.listdir(fd),key=os.fsencode):
                budget()
                child=os.stat(name,dir_fd=fd,follow_symlinks=False)
                need(stat.S_ISDIR(child.st_mode) or (stat.S_ISREG(child.st_mode) and child.st_nlink==1))
                flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
                if stat.S_ISDIR(child.st_mode):flags|=os.O_DIRECTORY
                childfd=os.open(name,flags,dir_fd=fd)
                try:
                    need(state(os.fstat(childfd))==state(child))
                    walk(childfd,rel+"/"+name,child)
                    need(state(os.stat(name,dir_fd=fd,follow_symlinks=False))==state(child))
                finally:os.close(childfd)
        elif stat.S_ISREG(a.st_mode):
            need(a.st_nlink==1)
            n=0;d=hashlib.sha256()
            while True:
                budget()
                data=os.read(fd,1024*1024)
                if not data:break
                n+=len(data);d.update(data)
            need(n==a.st_size)
            put(d.digest())
        else:raise Reject()
        budget()
        need(state(os.fstat(fd))==state(a) and metadata(fd)==attrs)
    a=root.lstat()
    need(stat.S_ISDIR(a.st_mode))
    fd=os.open(root,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_DIRECTORY)
    try:
        walk(fd,".",a)
        need(state(root.lstat())==state(a))
    finally:os.close(fd)
    return h.hexdigest()

