"""Real POSIX descriptor-relative deletion analog; no Swift/Darwin/iOS execution."""
import os,stat,tempfile,uuid,hashlib,time,errno,ctypes,sys
from pathlib import Path
R=Path(__file__).resolve().parents[1];t=time.perf_counter();n=0
def ck(label,p):
 global n
 assert p,label
 n+=1
def stamp(st,dir=False):
 if not (stat.S_ISDIR(st.st_mode) if dir else stat.S_ISREG(st.st_mode)):return None
 return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)
def obj(st):return st[:2] if st else None
def pathstamp(p,dir=False):
 try:return stamp(p.lstat(),dir)
 except OSError:return None
def relative(fd,name,dir=False):
 try:return stamp(os.stat(name,dir_fd=fd,follow_symlinks=False),dir)
 except OSError:return None
def open_dir(p,base=None):return os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=base)
def fixture(root):
 id=str(uuid.uuid4()).upper();d=root/id;d.mkdir()
 files=(f'capture-{id}-diagnostic.json','recording-state.json',f'capture-{id}.mov')
 for name in files:(d/name).write_bytes(name.encode())
 return id,d,files
def fd_delete(root,d,files,expected,hook=lambda *args:None):
 # Same safety architecture as Swift candidate. Keep unknown additions if rmdir fails.
 rootfd=open_dir(root);dirfd=None
 try:
  if obj(relative(rootfd,d.name,True))!=obj(expected):return 'reject'
  dirfd=open_dir(d.name,rootfd)
  if obj(stamp(os.fstat(dirfd),True))!=obj(expected):return 'reject'
  if any(relative(dirfd,name)!=expectedFile for name,expectedFile in files.items()):return 'reject'
  hook('preflight',rootfd,dirfd)
  for name,expectedFile in files.items():
   if obj(relative(rootfd,d.name,True))!=obj(expected):return 'pending'
   try:f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=dirfd)
   except OSError:return 'pending'
   try:
    if stamp(os.fstat(f))!=expectedFile or relative(dirfd,name)!=expectedFile:return 'pending'
    hook('preunlink',rootfd,dirfd)
    try:os.unlink(name,dir_fd=dirfd)
    except OSError:return 'pending'
   finally:os.close(f)
   hook('postunlink',rootfd,dirfd)
  if obj(relative(rootfd,d.name,True))!=obj(expected):return 'pending'
  try:os.rmdir(d.name,dir_fd=rootfd)
  except OSError:return 'pending'
  return 'deleted'
 finally:
  if dirfd is not None:os.close(dirfd)
  os.close(rootfd)
def intent_check(original_dir,original_children,new_dir,new_children):
 return obj(original_dir)==obj(new_dir) and all(original_children.get(k)==v for k,v in new_children.items())
with tempfile.TemporaryDirectory() as tmp:
 root=Path(tmp);private=root/'private';private.mkdir();shared=root/'shared';shared.mkdir()
 for mode in ['normal','unknown_file','unknown_dir','swap_directory','swap_file','same_inode_size','fifo','symlink','partial_then_retry','missing','foreign_pending','unknown_retry','unknown_with_same_filename_directory']:
  id,d,names=fixture(shared)
  original=pathstamp(d,True);children={name:pathstamp(d/name) for name in names}
  pending=private/('.delete-'+id);d.rename(pending);q=pending
  ds=pathstamp(q,True)
  ck('same rename identity',obj(ds)==obj(original))
  once=[False]
  def hook(phase,rootfd,dirfd):
   if once[0]:return
   if mode=='unknown_file' and phase=='preflight':
    f=os.open('foreign.bin',os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600,dir_fd=dirfd);os.write(f,b'preserve');os.close(f);once[0]=True
   elif mode=='unknown_dir' and phase=='preflight':
    os.mkdir('foreign-dir',dir_fd=dirfd);once[0]=True
   elif mode=='swap_directory' and phase=='preflight':
    os.rename(q.name,'retained-'+id,src_dir_fd=rootfd,dst_dir_fd=rootfd);os.mkdir(q.name,dir_fd=rootfd);once[0]=True
   elif mode in ('swap_file','same_inode_size','fifo','symlink') and phase=='preflight':
    target=q/names[0]
    if mode=='same_inode_size':
     before=target.lstat();target.write_bytes(b'x'*before.st_size);os.utime(target,ns=(before.st_atime_ns,before.st_mtime_ns-1000000000));ck('same inode/size different time',obj(pathstamp(target))==obj(children[names[0]]) and target.stat().st_size==before.st_size and pathstamp(target)!=children[names[0]])
    else:
     target.rename(q/'replacement-original')
     if mode=='swap_file':target.write_bytes(b'replacement')
     elif mode=='fifo':os.mkfifo(target)
     else:target.symlink_to(q/'replacement-original')
    once[0]=True
   elif mode=='unknown_with_same_filename_directory' and phase=='preunlink':
    # after final identity check: unlinkat without AT_REMOVEDIR cannot delete directory.
    target=q/names[0];target.rename(q/'replacement-original');target.mkdir();once[0]=True
   elif mode=='partial_then_retry' and phase=='postunlink':
    (q/'new-unknown').write_bytes(b'keep');once[0]=True
  if mode=='missing':
   (q/names[0]).unlink()
   ck('missing before retry rejected old full proof',fd_delete(private,q,children,ds)=='reject');continue
  if mode=='foreign_pending':
   q.rename(private/('old-'+id));q.mkdir()
   for name in names:(q/name).write_bytes(name.encode())
   ck('foreign pending rejected',not intent_check(original,children,pathstamp(q,True),{name:pathstamp(q/name) for name in names}));continue
  if mode=='unknown_retry':
   (q/names[0]).unlink();(q/names[0]).write_bytes(b'foreign')
   ck('recreated same basename refused',not intent_check(original,children,pathstamp(q,True),{name:pathstamp(q/name) for name in names}));continue
  result=fd_delete(private,q,children,ds,hook)
  if mode=='normal':ck(mode,result=='deleted' and not q.exists())
  elif mode=='unknown_file':ck(mode,result=='pending' and (q/'foreign.bin').read_bytes()==b'preserve')
  elif mode=='unknown_dir':ck(mode,result=='pending' and (q/'foreign-dir').is_dir())
  elif mode=='swap_directory':ck(mode,result=='pending' and q.is_dir() and (private/('retained-'+id)/names[2]).exists())
  elif mode=='unknown_with_same_filename_directory':ck(mode,result=='pending' and (q/names[0]).is_dir() and (q/'replacement-original').is_file())
  elif mode=='partial_then_retry':
   ck(mode,result=='pending' and (q/'new-unknown').exists())
   # unknown deliberately removed externally, remaining files all belong to original intent
   (q/'new-unknown').unlink()
   current={name:pathstamp(q/name) for name in names if (q/name).exists()}
   ck('restart intent subset',intent_check(original,children,pathstamp(q,True),current))
   ck('restart pending empty cleanup',fd_delete(private,q,current,pathstamp(q,True))=='deleted' and not q.exists())
  else:ck(mode,result=='pending' and (q/names[2]).exists())
 # Atomic exclusive rename actual Linux analog (not Darwin renameatx_np).
 if sys.platform=='linux':
  libc=ctypes.CDLL(None,use_errno=True);rename=libc.renameat2;rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
  id,d,files=fixture(shared);dest=private/('.delete-'+id);dest.mkdir();(dest/'protected').write_bytes(b'keep')
  a=open_dir(shared);b=open_dir(private)
  try:
   ck('exclusive target preexists',rename(a,id.encode(),b,dest.name.encode(),1)==-1 and ctypes.get_errno()==errno.EEXIST and d.exists() and (dest/'protected').exists())
   (dest/'protected').unlink();dest.rmdir()
   ck('exclusive move success',rename(a,id.encode(),b,dest.name.encode(),1)==0 and not d.exists() and dest.is_dir())
  finally:os.close(a);os.close(b)
s=(R/'CaptureTest/CaptureController.swift').read_text()
for label,snippet in {
 'mtime ns':'st.st_mtimespec.tv_nsec',
 'ctime ns':'st.st_ctimespec.tv_nsec',
 'private pending':'for:.applicationSupportDirectory',
 'exclusive move':'Darwin.renameatx_np(sourceFD,from,destinationFD,to,UInt32(RENAME_EXCL))',
 'directory descriptor':'O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC',
 'nofollow stat':'AT_SYMLINK_NOFOLLOW',
 'no recursive':'Darwin.unlinkat(dirFD,$0,0)',
 'rmdir':'Darwin.unlinkat(rootFD,$0,AT_REMOVEDIR)',
 'intent persisted prior move':'Self.persistIntent(intent,root:privateRoot)',
 'retry intent identity':'fresh.stamp.sameObject(intent.directory)',
 'retry subset':'files.allSatisfy({intent.files[$0.key]==$0.value})',
 'old directory stamp':'fresh.directoryStamp==capture.directoryStamp',
 'old child snapshot':'fresh.associatedFiles==capture.associatedFiles',
 'regular file descriptor':'O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC',
 }.items():ck(label,snippet in s)
ck('no FileManager recursive remove/move','removeItem(' not in s and 'moveItem(' not in s)
print(f'GALLERY_FD_PC_PASS {n} checks {time.perf_counter()-t:.6f}s; real POSIX analog + Swift static, not Darwin SDK or iOS')
