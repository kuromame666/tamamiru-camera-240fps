"""Nonsecret filesystem metadata proof. Native Mac required for Darwin result."""
import pathlib,sys,tempfile,os,ctypes
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools/internal_release")]
from archive_gate import fingerprint,metadata
from upload_policy_model import Reject
def set_attr(path,name,value):
    if sys.platform=="darwin":
        libc=ctypes.CDLL(None,use_errno=True)
        f=libc.setxattr;f.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_uint32,ctypes.c_int];f.restype=ctypes.c_int
        assert f(os.fsencode(path),name,value,len(value),0,0)==0
    else:os.setxattr(path,name,value)
with tempfile.TemporaryDirectory() as td:
    root=pathlib.Path(td).resolve();f=root/"synthetic";f.write_bytes(b"unchanged")
    name=b"com.example.synthetic" if sys.platform=="darwin" else b"user.synthetic"
    before=fingerprint(root);set_attr(f,name,b"one");after=fingerprint(root);assert before!=after
    fd=os.open(f,os.O_RDONLY)
    try:
        old=metadata(fd);assert any(x[0]==name for x in old)
        set_attr(f,name,b"two");assert metadata(fd)!=old and fingerprint(root)!=after
    finally:os.close(fd)
    if sys.platform=="darwin":
        set_attr(f,b"com.apple.ResourceFork",b"synthetic")
        try:fingerprint(root)
        except Reject:pass
        else:raise AssertionError("resource fork accepted")
        print("NATIVE_DARWIN_XATTR_RESOURCE_FORK_PASS")
    else:print("PC_XATTR_EQUIVALENT_PASS_NOT_DARWIN")
