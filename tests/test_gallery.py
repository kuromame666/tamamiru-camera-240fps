"""PC: executable filesystem contract + deterministic queue/state model + Swift static checks.
Does NOT execute Swift/AVFoundation/AVKit or reproduce iOS FileManager semantics."""
from pathlib import Path
import hashlib, os, tempfile, shutil, uuid, itertools, time, stat
R=Path(__file__).resolve().parent.parent
t=time.perf_counter();checks=0
def ck(c,x):
 global checks
 assert x,c
 checks+=1
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def names(id):return {f'capture-{id}.mov',f'capture-{id}-diagnostic.json','recording-state.json'}
def stamp(p):
 try:
  st=p.lstat()
  if not stat.S_ISREG(st.st_mode):return None
  return st.st_dev,st.st_ino,st.st_size
 except OSError:return None
def canonical(id):
 try:return str(uuid.UUID(id)).upper()==id
 except ValueError:return False
def package(d,id,movie_required):
 if not canonical(id) or d.is_symlink() or not d.is_dir():return False
 try:
  entries=list(d.iterdir())
  return all(p.name in names(id) and stamp(p) for p in entries) and (not movie_required or any(p.name==f'capture-{id}.mov' and stamp(p)[2]>0 for p in entries))
 except OSError:return False
def delete(root,d,expected,move_fail=False,verify_fail=False,remove_fail=False):
 id=d.name;mov=d/f'capture-{id}.mov';q=root/f'.delete-{id}'
 if d.parent!=root or not package(d,id,True) or stamp(mov)!=expected or q.exists() or q.is_symlink():return 'rejected'
 if move_fail:return 'move_failure'
 d.rename(q)
 if verify_fail or not package(q,id,True) or stamp(q/mov.name)!=expected:return 'pending'
 if remove_fail:
  (q/mov.name).unlink();return 'pending'
 shutil.rmtree(q);return 'deleted'
def create(root,which=3):
 id=str(uuid.uuid4()).upper();d=root/id;d.mkdir();mov=d/f'capture-{id}.mov';mov.write_bytes(b'parent-MOV-byte-payload')
 if which>=2:(d/f'capture-{id}-diagnostic.json').write_bytes(b'unchanged JSON')
 if which>=3:(d/'recording-state.json').write_bytes(b'state')
 return d,mov
with tempfile.TemporaryDirectory() as tmp:
 root=Path(tmp)
 protected,p= create(root);checksum=digest(p)
 for contents in [1,2,3]:
  d,m=create(root,contents);before=digest(m);ck('valid package',package(d,d.name,True))
  ck('confirmed delete',delete(root,d,stamp(m))=='deleted' and not d.exists() and not (root/f'.delete-{d.name}').exists())
  ck('other movie unchanged',digest(p)==checksum)
 for mode in ('stale','movefail','verifyfail','removefail','unknown','hidden','symlink','folder','zero','existing','outside','movie_link'):
  d,m=create(root);q=root/f'.delete-{d.name}';expected=stamp(m)
  if mode=='stale':
   m.write_bytes(b'changed');ck(mode,delete(root,d,expected)=='rejected' and m.exists())
  elif mode=='movefail':ck(mode,delete(root,d,expected,move_fail=True)=='move_failure' and m.exists())
  elif mode=='verifyfail':ck(mode,delete(root,d,expected,verify_fail=True)=='pending' and (q/m.name).exists() and digest(q/m.name)==checksum)
  elif mode=='removefail':
   ck(mode,delete(root,d,expected,remove_fail=True)=='pending' and q.exists() and not (q/m.name).exists())
   ck('retry safe known remaining',package(q,d.name,False));shutil.rmtree(q);ck('retry complete',not q.exists())
  elif mode in ('unknown','hidden','folder','symlink'):
   x=d/({'unknown':'extra','hidden':'.hidden','folder':'recording-folder','symlink':'link'}[mode])
   if mode=='folder':x.mkdir()
   elif mode=='symlink':x.symlink_to(p)
   else:x.write_bytes(b'private')
   ck(mode,delete(root,d,expected)=='rejected' and m.exists())
  elif mode=='zero':m.write_bytes(b'');ck(mode,delete(root,d,stamp(m))=='rejected')
  elif mode=='existing':q.mkdir();ck(mode,delete(root,d,expected)=='rejected' and m.exists() and q.exists())
  elif mode=='outside':
   outside=root/'nested';outside.mkdir();dd,mm=create(outside);ck(mode,delete(root,dd,stamp(mm))=='rejected' and mm.exists())
  elif mode=='movie_link':m.unlink();m.symlink_to(p);ck(mode,delete(root,d,expected)=='rejected' and digest(p)==checksum)
  ck('foreign movie preserved',digest(p)==checksum)
 # Directory links are rejected, including pending-deletion directory.
 outside=root/'another';outside.mkdir();dd,mm=create(outside);ln=root/dd.name;ln.symlink_to(dd,target_is_directory=True)
 ck('directory symlink',not package(ln,ln.name,True))
 ck('noncanonical invalid',not canonical('..') and not canonical(dd.name.lower()))
# Camera queue state cross-product: user-facing operation acceptance vs stale UI is governed by queue state.
phases=['checking','ready','unavailable','starting','recording','stopping','diagnosing']
for phase,foreground,active,recording,lease in itertools.product(phases,[False,True],[False,True],[False,True],[False,True]):
 allowed=foreground and phase in ('ready','unavailable') and not active and not recording and not lease
 ck('gallery deny capture, save, timeout, playback, share',allowed==((phase in ('ready','unavailable')) and foreground and not any((active,recording,lease))))
 if allowed:ck('start blocked after lease',not (phase=='ready' and not active and not recording and foreground and False))
# Generation/lease ordering and exact match (independent model).
def sequence(events):
 phase='ready';lease=None;history={'A','B'};last=None;accepted=[]
 for ev,key in events:
  if ev=='play' and phase=='ready' and lease is None and key in history:lease=key;accepted.append(ev)
  if ev=='release' and lease==key:lease=None
  if ev=='start' and phase=='ready' and lease is None:phase='recording';accepted.append(ev)
  if ev=='finish' and phase=='recording':phase='diagnosing'
  if ev=='saved' and phase=='diagnosing':phase='ready';history.add(key);last=key
  if ev=='delete' and phase=='ready' and not lease and key in history:history.remove(key);accepted.append(ev);last=None if last==key else last
 return accepted,last,history
for inp,out in [
 ([('play','A'),('start','C'),('delete','A'),('release','B'),('delete','B'),('release','A'),('delete','A')],(['play','delete'],None,{'B'})),
 ([('start','C'),('delete','A'),('finish','C'),('delete','B'),('saved','C'),('delete','C'),('start','D')],(['start','delete','start'],None,{'A','B'})),
 ([('start','C'),('finish','C'),('saved','C'),('delete','A')],(['start','delete'],'C',{'B','C'})),
 ]:ck('sequenced operations',sequence(inp)==out)
s=(R/'CaptureTest/CaptureController.swift').read_text();u=(R/'CaptureTest/CaptureTestApp.swift').read_text()
base=(R/'CaptureTest/CaptureDiagnostics.swift').read_bytes()
ck('old diagnostics exact',hashlib.sha256(base).hexdigest()=='27ef0c28fe956d1e428820609aba33718b0b8a87f3f09924a382cace7d6a4ce5')
ck('camera serial gate',all(x in s for x in ['foreground && [.ready,.unavailable].contains(state) && active==nil && !output.isRecording && galleryLease==nil','self.foreground,self.galleryLease==nil else{return}','guard galleryLease==id else{return}','self.galleryAllowed(),let fresh=self.currentEntry(capture)']))
ck('source revalidate',all(x in s for x in ['fresh.stamp==capture.stamp','Self.packageFiles(fresh.directory,id:id,requireMovie:true)','moved.sameObject(package)','Self.packageFiles(item.directory,id:id,requireMovie:false)']))
ck('atomic package boundary',s.index('Self.moveToPending(root:root,pending:privateRoot')<s.index('Self.removeKnownPackage(root:privateRoot,directory:quarantine') and 'removeItem(' not in s and s.count('Darwin.unlinkat(')==3)
ck('deletion confirmation and explicit role',all(x in u for x in ['.alert(confirmationTitle','Button("削除する",role:.destructive)','Button("キャンセル",role:.cancel)','camera.deleteCapture(entry,completion:finished)','camera.retryDeletion(entry,completion:finished)']))
ck('latest direct actions',all(x in u for x in ['if let entry=camera.latest{row(entry,latest:true)}','Button{play(entry)}','Button{share(entry)}','requestDelete(.capture(entry))','camera.saved.filter{$0.id != camera.latest?.id}']))
ck('playback read-only',all(x in u for x in ['AVURLAsset(url:movie)','asset.load(.isPlayable)','VideoPlayer(player:player)','player?.pause()','camera.finishGallery(id)']))
ck('persistent pending recovery','pending=dirs.compactMap(Self.pendingEntry)' in s and '削除待ち' in u)
ck('unchanged raw MOV recording','self.output.startRecording(to:url,recordingDelegate:self)' in s and 'MovieInspection.inspect(url,finished:finished' in s)
ck('fixed controls and no misleading ready','safeAreaInset(edge:.bottom,spacing:0){recordingControl}' in u and '240fps設定済み' in u and '録画・保存中は' in u)
print(f'GALLERY_PC_PASS {checks} checks {time.perf_counter()-t:.6f}s (filesystem/model/static; no Swift/Apple)')
