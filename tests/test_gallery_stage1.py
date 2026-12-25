"""PC isolated proofs for v3 Stage 1 additions. No UIKit/Swift or actual device bench."""
from pathlib import Path
import ctypes,errno,os,sys,tempfile,hashlib,time,json,math
R=Path(__file__).resolve().parents[1];start=time.perf_counter();checks=0
def ck(label,result):
 global checks
 assert result,label
 checks+=1
# Model documented conservative storage floor; no claim about real recording bitrates.
floor=512*1024**2;margin=128*1024**2
def projection(size,ticks,success=True,pts=True):
 if not(size>0 and success and pts and len(ticks)>1 and ticks[0]==0 and 600000<=ticks[-1]<=72000000):return None
 estimate=size*30/(ticks[-1]/600000)*1.5
 if not(math.isfinite(estimate) and 0<estimate<2**63-1-margin):return None
 return math.ceil(estimate)
def required(vals,selected="A"):
 usable=[v for f,v in vals if f==selected and v is not None][:3]
 return max([floor]+usable)+margin
def permitted(free,need):return free is not None and free>=need
for size,ticks,s,p,expect in [
 (100*1024**2,[0,6000000],True,True,450*1024**2),
 (200*1024**2,[0,6000000],True,True,900*1024**2),
 (100,[0,599999],True,True,None),(100,[0,72000001],True,True,None),
 (100,[10,600001],True,True,None),(100,[0,600000],False,True,None),(100,[0,600000],True,False,None),
 (0,[0,600000],True,True,None),(2**63-1,[0,600000],True,True,None),(100,[0,600000],True,True,4500)]:
 ck('capacity projection',projection(size,ticks,s,p)==expect)
ck('base floor',required([])==640*1024**2)
ck('upper observed',required([('A',900*1024**2),('A',None),('A',600*1024**2)])==1028*1024**2)
ck('skip missing entries',required([('A',None),('A',None),('A',None),('A',900*1024**2)])==1028*1024**2)
ck('skip other formats',required([('B',20*1024**3),('A',None),('A',900*1024**2)])==1028*1024**2)
ck('only newest three valid same-format',required([('A',600*1024**2),('A',None),('A',700*1024**2),('B',10**12),('A',800*1024**2),('A',10**12)])==928*1024**2)
ck('other format or unknown baseline',required([('B',10**12),('A',None)])==floor+margin)
ck('format switch recalcs',required([('A',10**12),('B',600*1024**2)],selected='B')==728*1024**2)
for free in [None,0,floor+margin-1,floor+margin,floor+margin+1]:
 ck('unknown and threshold',permitted(free,required([]))==(free is not None and free>=floor+margin))
# Actual POSIX restore analog: source directory private, no overwrite, preserves unknown items.
if sys.platform=='linux':
 libc=ctypes.CDLL(None,use_errno=True);rename=libc.renameat2;rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
 with tempfile.TemporaryDirectory() as d:
  d=Path(d);private=d/'pending';shared=d/'Documents';private.mkdir();shared.mkdir()
  id='00000000-0000-0000-0000-000000000001';name='.delete-'+id;q=private/name;q.mkdir()
  (q/'known.mov').write_bytes(b'original');(q/'unknown.bin').write_bytes(b'preserve');(q/'subdir').mkdir()
  before=q.stat().st_ino
  a=os.open(private,os.O_DIRECTORY|os.O_NOFOLLOW);b=os.open(shared,os.O_DIRECTORY|os.O_NOFOLLOW)
  try:
   dest=shared/id;dest.mkdir();(dest/'not-overwrite').write_bytes(b'other')
   ck('existing destination protected',rename(a,name.encode(),b,id.encode(),1)==-1 and ctypes.get_errno()==errno.EEXIST and q.exists() and (dest/'not-overwrite').read_bytes()==b'other')
   (dest/'not-overwrite').unlink();dest.rmdir()
   ck('exclusive pending restore',rename(a,name.encode(),b,id.encode(),1)==0 and not q.exists() and dest.stat().st_ino==before)
   ck('restore all surviving content',(dest/'known.mov').read_bytes()==b'original' and (dest/'unknown.bin').read_bytes()==b'preserve' and (dest/'subdir').is_dir())
   ck('deleted file never fabricated',not (dest/'gone.json').exists())
   ck('stale repeat refuses',rename(a,name.encode(),b,id.encode(),1)==-1)
  finally:os.close(a);os.close(b)
# Filesystem cache benchmark: identical stable metadata reads eliminated, every mutation invalidated.
# Timings on Linux Python JSON only, not a Swift or hardware latency estimate.
def stamp(p):
 st=p.lstat();return st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns
def snapshot(d):
 return stamp(d),tuple(sorted((p.name,stamp(p)) for p in d.iterdir()))
with tempfile.TemporaryDirectory() as tmp:
 root=Path(tmp)
 rows=[]
 for i in range(200):
  d=root/f'capture-{i:03}';d.mkdir();(d/'movie.mov').write_bytes(b'movie')
  (d/'diag.json').write_text(json.dumps({'pts':list(range(1800)),'status':'complete'}))
  (d/'marker.json').write_text('{"status":"complete"}')
  rows.append(d)
 for count in [0,100,200]:
  target=rows[:count];cache={};decodes=[0]
  def scan(use_cache):
   out={}
   for p in target:
    key=snapshot(p)
    if use_cache and p in cache and cache[p][0]==key:out[p]=cache[p]
    else:
     decodes[0]+=1;out[p]=(key,json.loads((p/'diag.json').read_bytes()))
   return out
  t=time.perf_counter();initial=scan(False);initial_time=time.perf_counter()-t
  cache=initial;decodes[0]=0
  t=time.perf_counter();again=scan(True);cached_time=time.perf_counter()-t
  ck('stable unchanged semantics',again==initial and decodes[0]==0)
  print(f'CACHE_MODEL {count} files initial_decodes={count} refresh_decodes={decodes[0]} initial_seconds={initial_time:.6f} refresh_seconds={cached_time:.6f}')
  if count:
   p=target[0]/'diag.json';old=p.read_bytes();new=old.replace(b'"complete"',b'"changed!"');ck('equal size mutation',len(new)==len(old) and new!=old);p.write_bytes(new)
   decodes[0]=0;updated=scan(True)
   ck('same-size child update invalidates',decodes[0]==1 and updated[target[0]][1]['status']=='changed!')
   p.write_bytes(old)
# Diagnostic meaning: strict equal intervals vs tolerant, never equals actual strike.
for ticks,ideal,tol in [([0,2500,5000],2,2),([0,2250,5000],0,2),([0,2249,5000],0,0),([0,2500,7500],1,1)]:
 gaps=[b-a for a,b in zip(ticks,ticks[1:])]
 ck('separate cadence counts',sum(g==2500 for g in gaps)==ideal and sum(2250<=g<=2750 for g in gaps)==tol)
s=(R/'CaptureTest/CaptureController.swift').read_text();u=(R/'CaptureTest/CaptureTestApp.swift').read_text()
for label,snippet in [
 ('exact 240 unchanged','self.output.startRecording(to:url,recordingDelegate:self)'),
 ('raw original inspect','MovieInspection.inspect(url,finished:finished'),
 ('diagnosis phase blocks start','self.state == .ready,self.active==nil'),
 ('projection floor','nominal30Bytes:Int64=512*1024*1024'),
 ('valid same-format sample filtering','filter{format != nil && $0.projectionFormat==format}.compactMap(\\.projected30Bytes).prefix(3)'),
 ('same format measured','report.settings.allSatisfy({$0.readbackExactly240 && $0.width==first.width && $0.height==first.height && $0.mediaSubtype==first.mediaSubtype})'),
 ('start re-eval','let root=try Self.root()\n            self.updateCapacityEstimate()'),
 ('margin','safetyBytes:Int64=128*1024*1024'),
 ('unknown space reject','guard let free=Self.capacity(root) else'),
 ('threshold gate before recording','guard free>=self.requiredSpace else'),
 ('cache exact directory','cached.directoryStamp==directoryStamp'),
 ('cache exact children','cached.associatedFiles==associated'),
 ('cache row not auth','let fresh=Self.entry(capture.directory)'),
 ('share original hash','DiagnosticExport.matchesMovie(report,movie)'),
 ('share recheck original','CaptureFileStamp.read(movie)==fresh.stamp'),
 ('share pair recheck','Self.packageFiles(d,id:d.lastPathComponent,requireMovie:true)==fresh.associatedFiles'),
 ('restore source nofollow','func restorePending(_ item:PendingCaptureDeletion'),
 ('restore exclusive no overwrite','Darwin.renameatx_np(sourceFD,from,destFD,to,UInt32(RENAME_EXCL))'),
 ]:ck(label,snippet in s)
for label,snippet in [
 ('fullscreen flex preview','CameraPreview(session:camera.session).frame(maxWidth:.infinity,maxHeight:.infinity)'),
 ('fixed stop','safeAreaInset(edge:.bottom,spacing:0){recordingControl}'),
 ('diagnostic separate','case .diagnostics:diagnosticsScreen'),
 ('gallery separate','case .gallery:galleryScreen'),
 ('settings separate','case .settings:settingsScreen'),
 ('safe text fit','ViewThatFits(in:.horizontal)'),
 ('state authoritative','if [.starting,.recording,.stopping,.diagnosing].contains(phase){screen = .camera}'),
 ('explicit restore','requestDelete(.restore(item))'),
 ('restore not destructive','既存フォルダを上書きせず、削除済みファイルは復元できません'),
 ('ideal distinction','理想等間隔（厳密2500tick）'),
 ('tolerance distinction','許容間隔（2250〜2750tick）'),
 ('non-impact guarantee','正常区間が存在しても、打撃時点のコマ条件'),
 ]:ck(label,snippet in u)
ck('no fixed preview 320','frame(height:320)' not in u)
ck('no product rewrite or network',all(x not in s+u for x in ['AVAssetExportSession','AVAssetWriter','URLSession','removeItem(']))
print(f'GALLERY_STAGE1_PC_PASS {checks} checks {time.perf_counter()-start:.6f}s, POSIX/Linux model and Swift static only')
