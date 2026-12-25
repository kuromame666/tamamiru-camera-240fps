import sys
import ctypes as C,subprocess,tempfile,bisect,random,time,plistlib,importlib.util
from pathlib import Path
from fractions import Fraction
P=Path(__file__).resolve().parent;R=P.parent
start=time.perf_counter();counts={};results={}
def ck(k,v):
 assert v,k;counts[k]=counts.get(k,0)+1
class Metrics(C.Structure):
 _fields_=[('count',C.c_int),('bad_gaps',C.c_int),('large_gaps',C.c_int),('longest',C.c_int),('valid_windows',C.c_int),('fps',C.c_double)]
class Win(C.Structure):
 _fields_=[('first',C.c_int),('anchor',C.c_int),('last',C.c_int),('end_boundary',C.c_int),('requested_start',C.c_int64),('requested_end',C.c_int64)]
def reference(p):
 gaps=[b-a for a,b in zip(p,p[1:])]
 if len(p)<2 or len(p)>8192 or any(d<=0 for d in gaps) or p[0]<-2**63+135000 or p[-1]>2**63-1-15000 or p[-1]-p[0]>72000000:return None
 bad=[0]
 for d in gaps:bad.append(bad[-1]+int(not 2250<=d<=2750))
 wins=[]
 for i,t in enumerate(p):
  lo=bisect.bisect_right(p,t-135000)-1;hi=bisect.bisect_left(p,t+15000)
  if lo>=0 and hi<len(p) and hi-lo==60 and i-lo==54 and bad[hi]==bad[lo]:
   wins.append((lo,i,hi-1,hi,t-135000,t+15000))
 run=longest=1
 for d in gaps:run=run+1 if 2250<=d<=2750 else 1;longest=max(run,longest)
 return len(p),bad[-1],sum(d>=4750 for d in gaps),longest,len(wins),(len(p)-1)*600000/(p[-1]-p[0]),wins[0] if wins else None
with tempfile.TemporaryDirectory() as td:
 so=Path(td)/'core.so'
 subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-O2','-fPIC','-dynamiclib' if sys.platform=='darwin' else '-shared',str(R/'CaptureTest/Core/TM44Cadence.c'),str(R/'CaptureTest/Core/CaptureWindow.c'),'-o',str(so)],check=True)
 L=C.CDLL(str(so))
 L.tm44_cadence_metrics.argtypes=[C.POINTER(C.c_int64),C.c_int,C.POINTER(Metrics)];L.tm44_cadence_metrics.restype=C.c_int
 L.tm_capture_first_window.argtypes=[C.POINTER(C.c_int64),C.c_int,C.POINTER(Win)];L.tm_capture_first_window.restype=C.c_int
 def run(p,k):
  p=list(p);a=(C.c_int64*len(p))(*p);m=Metrics();w=Win();g=reference(p);ok=L.tm44_cadence_metrics(a,len(p),C.byref(m));wk=L.tm_capture_first_window(a,len(p),C.byref(w))
  if g is None:ck(k,ok==0 and wk==0);return None
  val=tuple(getattr(m,f) for f,_ in Metrics._fields_)
  wt=tuple(getattr(w,f) for f,_ in Win._fields_) if wk else None
  ck(k,ok==1 and val[:5]==g[:5] and abs(val[5]-g[5])<1e-8 and wt==g[-1])
  return {'frames':m.count,'bad_gaps':m.bad_gaps,'large_gaps':m.large_gaps,'longest':m.longest,'valid_windows':m.valid_windows,'fps':m.fps,'first_window':wt}
 for n,t in enumerate([[],[0],[0,0],[0,2500,1000],range(0,60*2500,2500),range(0,61*2500,2500),range(0,61*5000,5000),[2500*i+(2500 if i>=54 else 0) for i in range(61)],[2500*i+(250 if i>=53 else 0) for i in range(61)],range(1234,1234+61*2500,2500),range(0,8193*2500,2500),[-2**63,-2**63+2500],[2**63-1-2500,2**63-1],[0,72000001],[0,2250,5000,9750,20000]]):run(t,'C boundary')
 r=random.Random(444)
 for i in range(120):
  ticks=[r.randint(-10000,10000)]
  for j in range(r.randint(60,500)):
   ticks.append(ticks[-1]+r.choice([2250,2500,2500,2500,2500,2750] if i%2 else [2250,2500,2500,2750,5000]))
  run(ticks,'C deterministic reference comparison')
# Pure PTS-normalization boundary model, Swift/CoreMedia execution not claimed.
def convert(times):
 if not times:return None
 if any(s<=0 or epoch!=times[0][2] or rounded for v,s,epoch,rounded in times):return None
 q=sorted(Fraction(v,s) for v,s,_,_ in times);t=[(f-q[0])*600000 for f in q]
 if len(q)<2 or any(x.denominator!=1 for x in t) or any(b<=a for a,b in zip(t,t[1:])):return None
 return list(map(int,t))
for q,w in [([(0,2400,0,False),(10,2400,0,False)],[0,2500]),([(10,2400,0,False),(0,2400,0,False)],[0,2500]),([(0,1001,0,False),(1,1001,0,False)],None),([(0,2400,0,False),(10,2400,1,False)],None),([(0,2400,0,False),(10,2400,0,True)],None),([(0,2400,0,False),(0,2400,0,False)],None),([(0,0,0,False),(10,2400,0,False)],None)]:ck('PTS model',convert(q)==w)
# Independent operation contract, not the Swift queue run.
class Op:
 def __init__(self,ok):self.phase='ready' if ok else 'unavailable';self.active=None;self.pending=False;self.share=[];self.diagnosis=False
 def start(self,id):
  if self.phase=='ready' and self.active is None:self.active=id;self.phase='starting';self.pending=False
 def stop(self):
  if self.phase=='starting':self.pending=True
  elif self.phase=='recording':self.phase='stopping'
 def begin(self,id):
  if self.active==id and self.phase=='starting':self.phase='stopping' if self.pending else 'recording'
 def finish(self,id,movie,meta,success):
  if self.active!=id:return
  self.active=None;self.phase='ready';self.share=([id+'.mov']+([id+'.json'] if meta else [])) if movie else []
  self.diagnosis=success and movie and meta
 def background(self):self.stop()
o=Op(False);o.start('a');ck('operation contract',o.active is None)
o=Op(True);o.start('a');o.start('b');ck('operation contract',o.active=='a')
o.begin('b');ck('operation contract',o.phase=='starting')
o.stop();o.begin('a');ck('operation contract',o.phase=='stopping')
o.finish('b',True,True,True);ck('operation contract',o.active=='a')
o.finish('a',True,False,False);ck('operation contract',o.share==['a.mov'] and not o.diagnosis)
o.start('b');o.begin('b');o.background();ck('operation contract',o.phase=='stopping')
o.finish('b',False,True,False);ck('operation contract',o.share==[])
o.start('c');o.begin('c');o.finish('c',True,True,True);ck('operation contract',o.share==['c.mov','c.json'])
o.start('d');o.finish('c',True,True,True);ck('operation contract',o.active=='d')
# Public-only source and privacy contract.
info=plistlib.loads((R/'CaptureTest/Info.plist').read_bytes())
ck("display name",info["CFBundleDisplayName"]=="たまみるカメラ")
ck("camera-only permission",set(k for k in info if k.endswith("UsageDescription"))=={"NSCameraUsageDescription"})
ck("local sharing",info["UIFileSharingEnabled"] and info["LSSupportsOpeningDocumentsInPlace"])
project=(R/'TamamiruCaptureTest.xcodeproj/project.pbxproj').read_text()
ck("unsigned placeholder",project.count("org.example.tamamiru.camera")==2 and project.count("CODE_SIGNING_ALLOWED = NO")==2)
s=(R/'CaptureTest/CaptureController.swift').read_text();d=(R/'CaptureTest/CaptureDiagnostics.swift').read_text();u=(R/'CaptureTest/CaptureTestApp.swift').read_text()
ck("no automatic network or rewrite",all(x not in s+d+u for x in ("AVAssetExportSession","AVAssetWriter","AVMediaType.audio","URLSession","PHPhotoLibrary")))
ck("manual deletion only","removeItem(" not in s and s.count("Darwin.unlinkat(")==3 and "func deleteCapture(" in s and "func retryDeletion(" in s and 'Button("削除する",role:.destructive)' in u)
ck("manual local share","FileShare(urls:payload.urls)" in u and "output.startRecording(to:url,recordingDelegate:self)" in s)
spec=importlib.util.spec_from_file_location("verify_unsigned",R/"tools/verify_unsigned.py")
v=importlib.util.module_from_spec(spec);spec.loader.exec_module(v)
privacy=plistlib.loads((R/"CaptureTest/PrivacyInfo.xcprivacy").read_bytes())
product=dict(info,CFBundleIdentifier="org.example.tamamiru.camera",DTPlatformName="iphonesimulator",CFBundleSupportedPlatforms=["iPhoneSimulator"],MinimumOSVersion="17.0")
v.verify(product,privacy,privacy);ck("unsigned metadata positive",True)
for k,val in [("CFBundleIdentifier","other"),("CFBundleDisplayName","other"),("DTPlatformName","iphoneos"),("CFBundleVersion","1"),("CFBundleVersion","2")]:
    try:v.verify(dict(product,**{k:val}),privacy,privacy)
    except AssertionError:ck("unsigned metadata negative",True)
    else:raise AssertionError(k)
print(f"SYNTHETIC_TESTS_PASS {sum(counts.values())} checks {time.perf_counter()-start:.6f}s; C + synthetic models/static; no real camera or SDK execution by test itself")

# Independent offline review before the existing SDK/signing stages.
subprocess.run([sys.executable, '-B', str(P/'rights_gate_test.py')], check=True)
subprocess.run([sys.executable, '-B', str(P/'rights_gate.py')], check=True)
