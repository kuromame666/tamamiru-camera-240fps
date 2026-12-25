import sys,pathlib,time,copy,io,contextlib,json,os,runpy
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.dont_write_bytecode=True;sys.path[:0]=[str(ROOT/"tools/internal_release"),str(ROOT/"tools")]
import github_reservation as g
from upload_policy_model import Reject
t=time.perf_counter();checks=0
def ck(x):
 global checks
 assert x;checks+=1
def deny(f):
 global checks
 try:f()
 except (Reject,ValueError,TypeError,KeyError):checks+=1;return
 raise AssertionError("accepted")
c="a"*40;o="b"*40;ui="c"*64
class Backend:
 def __init__(self,fault="none"):
  self.fault=fault;self.refs={};self.calls=[]
 def repository_id(self):return "99" if self.fault=="repo" else "1"
 def read_policy(self,id):
  p=dict(id=1,target="tag",source_type="Repository",enforcement="active",bypass_actors=[],conditions={"ref_name":{"include":[g.PATTERN],"exclude":[]}},rules=[{"type":"deletion"},{"type":"update"}])
  if self.fault=="bypass":p["bypass_actors"]=["other"]
  if self.fault=="omitted":del p["bypass_actors"]
  if self.fault=="wrong-rule":p["rules"]=[]
  return p
 def read_commit(self,s):return (404,{}) if self.fault=="unknown-commit" and s==o else (200,{"sha":s})
 def payload(self,r):return {"ref":r,"object":{"type":"commit","sha":self.refs[r]}}
 def create_ref(self,r,sha):
  self.calls.append("create")
  if r in self.refs:return (201 if self.fault=="duplicate-201" else 422),self.payload(r)
  self.refs[r]=sha;return (500 if self.fault=="ambiguous" else 201),self.payload(r)
 def read_ref(self,r):
  self.calls.append("get")
  return 200,self.payload(r)
 def probe_update(self,sha):
  self.calls.append("patch")
  if self.fault=="update-allowed":self.refs[g.PROBE]=sha;return 200,{}
  if self.fault=="update-mutate":self.refs[g.PROBE]=sha
  return 403,{"category":"UNKNOWN" if self.fault=="generic-update-error" else "REPOSITORY_RULE_VIOLATION"}
 def probe_delete(self):
  self.calls.append("delete")
  if self.fault=="delete-allowed":return 204,{}
  return 422,{"category":"UNKNOWN" if self.fault=="generic-delete-error" else "REPOSITORY_RULE_VIOLATION"}
for f in ("none","omitted"):
 b=Backend(f);ck(g.proof_probe(b,"1",1,ui,c,o)==("BYPASS_API_EXACT" if f=="none" else "BYPASS_UI_PIN_REQUIRED"))
 ck(b.calls==["create","get","create","patch","get","delete","get"])
 deny(lambda:g.proof_probe(b,"1",1,ui,c,o))
for f in ("repo","bypass","wrong-rule","ambiguous","duplicate-201","update-allowed","update-mutate","delete-allowed","unknown-commit","generic-update-error","generic-delete-error"):
 deny(lambda f=f:g.proof_probe(Backend(f),"1",1,ui,c,o))
deny(lambda:g.proof_probe(Backend(),"1",1,"INVALID",c,o))
deny(lambda:g.proof_probe(Backend(),"1",1,ui,c,c))
# Concrete HTTP adapter method/URL/body restrictions: fake opener, no network.
class Response:
 status=200
 def __init__(self,url):self.url=url
 def geturl(self):return self.url
 def read(self,n):return b'{"id":1}'
 def __enter__(self):return self
 def __exit__(self,*args):pass
class Opener:
 def __init__(self):self.requests=[]
 def open(self,req,timeout):self.requests.append(req);return Response(req.full_url)
with patch("urllib.request.build_opener",return_value=Opener()) as p:
 a=g.GitHub("owner/repo","synthetic token");ck(a.repository_id()=="1")
 ck(a.opener.requests[0].full_url=="https://api.github.com/repos/owner/repo")
 for r in (g.REF1,g.REF2,g.PROBE):a.read_ref(r)
 deny(lambda:a.create_ref(g.REF1,c));deny(lambda:a.create_ref(g.REF2,c))
 reserve=g.GitHub("owner/repo","synthetic token",purpose="reservation");reserve.create_ref(g.REF1,c);reserve.create_ref(g.REF2,c);deny(lambda:reserve.create_ref(g.PROBE,c));deny(lambda:reserve.probe_update(o));deny(lambda:reserve.probe_delete())
 reader=g.GitHub("owner/repo","synthetic token",purpose="read");deny(lambda:reader.create_ref(g.REF1,c));deny(lambda:reader.create_ref(g.REF2,c));deny(lambda:reader.probe_update(o));deny(lambda:reader.probe_delete())
 deny(lambda:a.call("PATCH",g.api_path(g.REF2),{"sha":o,"force":False}))
 deny(lambda:a.call("DELETE",g.api_path(g.REF1)))
 deny(lambda:a.call("POST","/rulesets/1",{}))
 deny(lambda:a.call("GET","/unrelated"))
 a.probe_update(o);a.probe_delete()
 ck(a.opener.requests[-2].full_url.endswith("/git/refs/tags/camera-consumed-probe-v0.0.0-b0") and json.loads(a.opener.requests[-2].data)["force"] is True and a.opener.requests[-1].method=="DELETE")
 ck(all("api.github.com/repos/owner/repo" in req.full_url for req in a.opener.requests))
w=(ROOT/".github/workflows/reservation-probe.yml").read_text()
ck("contents: write" in w and w.count("contents: write")==1 and "environment:" not in w and "secrets." not in w and "github.token" in w and "xcodebuild" not in w)
ck("cancel-in-progress: false" in w and "github.run_attempt == 1" in w and "github.ref_protected == true" in w)
# Exact deployed launcher argv: positive calls proof and fixed markers; absent
# or wrong mode rejects before source/provider calls.
import owner_signing as sign
launcher=ROOT/"tools/reservation_probe_entry.py"
ck("python3 -I -B tools/reservation_probe_entry.py probe" in w)
env=dict(GITHUB_TOKEN="synthetic",GITHUB_RUN_ID="123",RESERVATION_PROBE_ENABLED="true",RESERVATION_RULESET_ID="1",RESERVATION_PROBE_COMMIT=c,GITHUB_SHA=c,GITHUB_REPOSITORY="owner/repo",GITHUB_REPOSITORY_ID="1",RESERVATION_POLICY_UI_SHA256=ui,RESERVATION_PROBE_OTHER_COMMIT=o)
for args,expected in ((["probe"],0),([],2),(["reserve"],2)):
 with patch.dict(os.environ,env,clear=True),patch.object(sys,"argv",[str(launcher)]+args),patch.object(sign,"source_gate"),patch.object(g,"GitHub",return_value=Backend()),contextlib.redirect_stdout(io.StringIO()) as output:
  try:runpy.run_path(str(launcher),run_name="__main__")
  except SystemExit as x:ck(x.code==expected)
  else:raise AssertionError("launcher did not exit")
  ck(("RESERVATION_PROBE_CREATE_DUPLICATE_UPDATE_DELETE_PASS" in output.getvalue())==(expected==0))
print(f"RESERVATION_PROBE_PC_PASS {checks} checks {time.perf_counter()-t:.6f}s")
