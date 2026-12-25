"""Offline owner-review/new-build reservation and exact archive send boundary."""
import sys,pathlib,copy,time,json,base64,hashlib,urllib.parse,urllib.error,io,contextlib,tempfile,plistlib
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.dont_write_bytecode=True
sys.path[:0]=[str(ROOT/"tools/internal_release"),str(ROOT/"tools")]
import build2_release as b,owner_signing as sign
from upload_policy_model import Reject
from team_adapter import TARGET
t0=time.perf_counter();n=0
def ck(x):
 global n
 assert x;n+=1
def deny(f):
 global n
 try:f()
 except (Reject,sign.Gate,KeyError,TypeError,ValueError):n+=1;return
 raise AssertionError("accepted")
now=1800000000; clock=lambda:now
e=dict(app_id="111",bundle="org.example.synthetic.camera",group_id="group",owner_tester_id="tester",version="0.1.0",build="2",commit="a"*40,run_id="123",team="ABCDEFGHIJ",profile_uuid="11111111-2222-3333-4444-555555555555")
record={k:e[k] for k in TARGET}
record.update(observed_at=now-10,ui_group_evidence_sha256="f"*64,new_number_approval_sha256="e"*64,only_internal_group=True,manual_assignment=True,no_external_or_auto=True,no_prior_build2_send=True,old_build1_never_retry=True,operator_exclusive=True)
pins=dict(owner_review_sha256=b.digest(record),review_expires_at=now+100,run_id="123",commit="a"*40,repository_id="22",old_seed_commit="b"*40,ruleset_id=4,governance_evidence_sha256="c"*64)
key=ec.generate_private_key(ec.SECP256R1());pem=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
pub=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
fields=tuple((k,e[k]) for k in TARGET)+tuple(dict(key_id="ABCDEFGHIJ",issuer="11111111-2222-3333-4444-555555555555",public_key_sha256=hashlib.sha256(pub).hexdigest(),_credential_mode="persistent",_expires_at=now+300).items())
prefix="/v1/apps/111";direct=prefix+"/buildUploads";rel=prefix+"/relationships/buildUploads"
page=lambda data:dict(data=data,links={"next":None},meta={"paging":{"total":len(data)}})
group=dict(type="betaGroups",id="group",attributes=dict(isInternalGroup=True,hasAccessToAllBuilds=False,publicLinkEnabled=False))
data={prefix:{"data":{"type":"apps","id":"111","attributes":{"bundleId":e["bundle"]}}},prefix+"/builds":page([]),direct:page([]),rel:page([]),prefix+"/betaGroups":page([group]),"/v1/betaTesters":page([dict(type="betaTesters",id="tester")]),"/v1/betaGroups/group/betaTesters":page([dict(type="betaTesters",id="tester")])}
def setup(fault="double403"):
 def tr(url,jwt):
  path=urllib.parse.urlsplit(url).path
  def forbidden(status=403,code="SECRET_NOT_PRINTED"):
   return urllib.error.HTTPError(url,status,"SECRET_NOT_PRINTED",{},io.BytesIO(json.dumps({"errors":[{"status":str(status),"code":code}]}).encode()))
  if path==direct and fault in ("double403","rel-empty","rel-partial","rel-401","agreement","bad-page"):
   raise forbidden(code="FORBIDDEN.REQUIRED_AGREEMENTS_MISSING_OR_EXPIRED" if fault=="agreement" else "UNKNOWN")
  if path==rel and fault=="double403":raise forbidden()
  if path==rel and fault=="rel-401":raise forbidden(401)
  if path==rel and fault=="rel-partial":
   if "cursor" in url:raise forbidden()
   return dict(data=[dict(type="buildUploads",id="hidden")],links={"next":b.ORIGIN+rel+"?cursor=z"},meta={"paging":{"total":2}})
  if path==direct and fault=="nonempty":return page([dict(type="buildUploads",id="old")])
  if path==rel and fault=="bad-page":return {"data":[],"links":{"next":"https://example.invalid"},"meta":{"paging":{"total":1}}}
  if path==prefix+"/builds" and fault=="registered":return page([dict(type="builds",id="previous")])
  if path==prefix+"/betaGroups":
   if fault=="contradiction":return page([dict(group,attributes=dict(group["attributes"],isInternalGroup=False))])
   if fault=="bool-int":return page([dict(group,attributes=dict(group["attributes"],publicLinkEnabled=0))])
   if fault=="double403":return page([dict(group,attributes={"isInternalGroup":True,"hasAccessToAllBuilds":None})])
  if path=="/v1/betaTesters" and fault=="foreign-tester":return page([dict(type="betaTesters",id="other")])
  return copy.deepcopy(data[path])
 return tr
def initial(fault="double403",r=record,p=pins):
 with contextlib.redirect_stdout(io.StringIO()) as out:
  s=b.Build2ASC(fields,key,clock,setup(fault)).initial_build2(e,r,p)
 ck("SECRET_NOT_PRINTED" not in out.getvalue())
 return s
ck(initial()["history"]=="UNKNOWN_DUAL_403_OWNER_NEW_NUMBER")
ck(initial()["group_source"]=="OWNER_UI_COMPLEMENT")
ck(initial("rel-empty")["history"]=="RELATIONSHIP_EMPTY")
ck(initial("none")["history"]=="DIRECT_EMPTY")
for fault in ("rel-partial","rel-401","agreement","bad-page","nonempty","registered","contradiction","bool-int","foreign-tester"):
 with contextlib.redirect_stdout(io.StringIO()):deny(lambda fault=fault:initial(fault))
for k in ("only_internal_group","manual_assignment","no_external_or_auto","no_prior_build2_send","old_build1_never_retry","operator_exclusive"):
 r=dict(record,**{k:False});deny(lambda r=r:b.owner_review(e,r,dict(pins,owner_review_sha256=b.digest(r)),now))
for k,v in (("run_id","999"),("commit","c"*40),("build","1"),("observed_at",now-1201),("app_id","999"),("group_id","other"),("ui_group_evidence_sha256","invalid")):
 r=dict(record,**{k:v});deny(lambda r=r:b.owner_review(e,r,dict(pins,owner_review_sha256=b.digest(r)),now))
deny(lambda:b.owner_review(e,record,dict(pins,owner_review_sha256="0"*64),now))
deny(lambda:b.owner_review(e,record,pins,now+101))
class Backend:
 def __init__(self,mode="normal"):
  self.mode=mode; self.refs={b.REF1:pins["old_seed_commit"]};self.creates=0
 def repository_id(self):return "99" if self.mode=="repo" else "22"
 def read_policy(self,k):
  return dict(id=4,target="tag",source_type="Repository",enforcement="active",bypass_actors=["other"] if self.mode=="bypass" else [],conditions={"ref_name":{"include":[b.PATTERN],"exclude":[]}},rules=[dict(type="update"),dict(type="deletion")])
 def ref(self,r,s):return {"ref":r,"object":{"type":"commit","sha":s}}
 def read_ref(self,r):
  if r not in self.refs or (r==b.REF1 and self.mode=="no-seed"):return 404,{}
  return 200,self.ref(r,"0"*40 if self.mode=="changed" else self.refs[r])
 def create_ref(self,r,s):
  self.creates+=1
  if r in self.refs:return 422,{}
  self.refs[r]=s;return (500 if self.mode=="ambiguous" else 201),self.ref(r,s)
for fault in ("repo","bypass","no-seed","changed","ambiguous"):
 bb=Backend(fault);deny(lambda:b.reserve(e,record,pins,clock,bb))
 if fault!="ambiguous":ck(bb.creates==0)
bb=Backend();ck(b.reserve(e,record,pins,clock,bb)["reservation"]=="NEW_REF_CONFIRMED")
deny(lambda:b.reserve(e,record,pins,clock,bb));ck(bb.creates==2 and b.REF1 in bb.refs)
class Runner:
 def __init__(self,result):self.calls=0;self.result=result
 def run_upload(self,argv):
  self.calls+=1;ck("-allowProvisioningUpdates" not in argv and argv[:2]==["xcodebuild","-exportArchive"])
  opts=plistlib.loads(pathlib.Path(argv[argv.index("-exportOptionsPlist")+1]).read_bytes())
  ck(opts["destination"]=="upload" and opts["testFlightInternalTestingOnly"] is True and opts["manageAppVersionAndBuildNumber"] is False)
  ck(pathlib.Path(argv[argv.index("-authenticationKeyPath")+1]).stat().st_mode&0o777==0o600)
  return self.result
with tempfile.TemporaryDirectory() as td:
 root=pathlib.Path(td).resolve();archive=root/"archive";archive.mkdir();(archive/"data").write_bytes(b"dummy archive")
 options=root/"Options.plist";ipa=root/"local.ipa";ipa.write_bytes(b"dummy verified ipa")
 q=dict(e,leaf_sha1="A"*40); options.write_bytes(plistlib.dumps(sign.export_options(q,q["leaf_sha1"])))
 contract={k:q[k] for k in ("bundle","team","profile_uuid","leaf_sha1","version","build")}
 env=dict(GITHUB_RUN_ID="123",GITHUB_RUN_ATTEMPT="1",GITHUB_SHA=e["commit"],GITHUB_REPOSITORY_OWNER="owner",GITHUB_ACTOR="owner",GITHUB_TRIGGERING_ACTOR="owner",GITHUB_REPOSITORY_OWNER_ID="11",GITHUB_ACTOR_ID="11",APPROVED_OWNER_LOGIN_SHA256=sign.sha(b"owner"),APPROVED_OWNER_ID_SHA256=sign.sha(b"11"),APPROVED_REPOSITORY_ID="22",GITHUB_REPOSITORY_ID="22",APPROVED_SHA=e["commit"],APPROVED_WORKFLOW_SHA=e["commit"],QA_APPROVED_SHA=e["commit"],GITHUB_WORKFLOW_SHA=e["commit"],GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_REF="refs/heads/main",GITHUB_REF_PROTECTED="true",SETTINGS_REVIEWED="true")
 def attempt(bb,rr,change=False):
  gate=b.Build2Gate(e,fields,pem,env,clock,setup(),rr,record,pins,bb)
  gate.preflight();gate.before_archive_validation(archive);gate.after_archive(archive,contract);gate.after_export(archive)
  if change:(archive/"new").write_bytes(b"tamper")
  gate.verified(archive,options,ipa,contract)
  gate.after_cleanup()
  with contextlib.redirect_stdout(io.StringIO()) as out:ck(gate.emit()==2 and "APPLE_RECEIPT_UI_REQUIRED_NO_RETRY" in out.getvalue())
 for outcome in ("XCODE_RETURNED_SUCCESS","XCODE_EXIT_FAILURE","XCODE_REJECTED_OR_UNKNOWN"):
  bb=Backend();rr=Runner(outcome)
  with contextlib.redirect_stdout(io.StringIO()):attempt(bb,rr);deny(lambda:attempt(bb,rr))
  ck(rr.calls==1 and len(bb.refs)==2)
 bb=Backend();rr=Runner("XCODE_RETURNED_SUCCESS")
 with contextlib.redirect_stdout(io.StringIO()):deny(lambda:attempt(bb,rr,True))
 ck(rr.calls==0 and bb.creates==0)
# Existing production CLI and workflow remain explicitly closed.
with patch.object(sign.sys,"argv",["owner_signing.py","persistent_upload"]),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
 ck(sign.main()==2)
print(f"BUILD2_ISOLATED_PC_PASS {n} checks {time.perf_counter()-t0:.6f}s")
# Actual provider receipt, protected gate and CLI/launcher wiring tests.
import build2_live as live,github_reservation as gh
from persistent import MODE_UPLOAD
import os,runpy
env.update(GITHUB_REPOSITORY="owner/repo",ASC_RUN_MODE=MODE_UPLOAD,ASC_APPROVED_MODE=MODE_UPLOAD,ASC_APPROVED_RUN_ID="123",ASC_APPROVED_COMMIT=e["commit"],ASC_APPROVED_VERSION="0.1.0",ASC_APPROVED_BUILD="2",ASC_RUN_APPROVAL_SHA256="d"*64,ASC_APPROVED_AT=str(now-10),ASC_APPROVED_UNTIL=str(now+100),ASC_EXCLUSIVE_OPERATION_REVIEWED="true",ASC_NO_REPIN_OR_RESEND="true",RESERVATION_BUILD2_ENABLED="true",RESERVATION_BUILD2_COMMIT=e["commit"],RESERVATION_BUILD2_APPROVAL_SHA256=record["new_number_approval_sha256"],RESERVATION_RULESET_ID="4",RESERVATION_POLICY_UI_SHA256=pins["governance_evidence_sha256"],RESERVATION_PROBE_COMMIT="c"*40,RESERVATION_PROBE_EVIDENCE_SHA256="a"*64,RESERVATION_PROBE_VERIFIED="true",RESERVATION_OLD_SEED_COMMIT=e["commit"],RESERVATION_OLD_SEED_HISTORICAL_COMMIT=pins["old_seed_commit"],RESERVATION_RECEIPT_STATE="NEW_REF_CONFIRMED",RESERVATION_RECEIPT_REF=b.REF2,RESERVATION_RECEIPT_COMMIT=e["commit"],RESERVATION_RECEIPT_RUN="123",RESERVATION_RECEIPT_ATTEMPT="1",ASC_OWNER_UI_REVIEWED="true",ASC_NEW_NUMBER_EXCLUSIVE_APPROVED="true",ASC_OWNER_UI_EVIDENCE_SHA256=record["ui_group_evidence_sha256"],ASC_OWNER_UI_CONTRACT_SHA256=b.digest(record),ASC_OWNER_UI_OBSERVED_AT=str(record["observed_at"]))
env["RESERVATION_OLD_SEED_BINDING_SHA256"]=gh.seed_binding(env,env["RESERVATION_OLD_SEED_COMMIT"],env["RESERVATION_OLD_SEED_HISTORICAL_COMMIT"])
class LiveBackend(Backend):
 def __init__(self,mode="none"):
  super().__init__(mode);self.refs[gh.PROBE]=env["RESERVATION_PROBE_COMMIT"];self.refs[b.REF1]=env["RESERVATION_OLD_SEED_COMMIT"]
 def read_commit(self,sha):return 200,{"sha":sha}
 def read_policy(self,k):
  p=super().read_policy(k)
  if self.mode=="omitted":del p["bypass_actors"]
  return p
# First run seeds the historical exact commit, then a new build ref.
missing=LiveBackend("omitted");del missing.refs[b.REF1]
ck(gh.actual_reserve(env,missing)["ref"]==b.REF2 and missing.refs[b.REF1]==env["RESERVATION_OLD_SEED_COMMIT"] and missing.creates==2)
deny(lambda:gh.actual_reserve(env,missing));ck(missing.creates==3)
for mode in ("ambiguous","changed"):
 x=LiveBackend(mode)
 if mode=="ambiguous":del x.refs[b.REF1]
 deny(lambda x=x:gh.actual_reserve(env,x));ck(b.REF2 not in x.refs)
badenv=dict(env,RESERVATION_OLD_SEED_COMMIT="e"*40);badenv["RESERVATION_OLD_SEED_BINDING_SHA256"]=gh.seed_binding(badenv,"e"*40,env["RESERVATION_OLD_SEED_HISTORICAL_COMMIT"])
badseed=LiveBackend();del badseed.refs[b.REF1];deny(lambda:gh.actual_reserve(badenv,badseed));ck(badseed.creates==0)
bad=LiveBackend();bad.refs[b.REF1]="e"*40
deny(lambda:gh.actual_reserve(env,bad));ck(bad.creates==0)
# Concurrent reservations: atomic backend create, no second sender authority.
import threading
from concurrent.futures import ThreadPoolExecutor
class ConcurrentBackend(LiveBackend):
 def __init__(self,seeded):
  super().__init__("omitted");self.lock=threading.RLock()
  if not seeded:del self.refs[b.REF1]
 def create_ref(self,r,s):
  with self.lock:return super().create_ref(r,s)
 def read_ref(self,r):
  with self.lock:return super().read_ref(r)
for seeded in (True,False):
 x=ConcurrentBackend(seeded)
 def work():
  try:return gh.actual_reserve(env,x)["reservation"]
  except Reject:return "REJECTED"
 with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(lambda _:work(),range(2)))
 ck(sorted(results)==["NEW_REF_CONFIRMED","REJECTED"] and x.refs[b.REF1]==env["RESERVATION_OLD_SEED_COMMIT"] and x.refs[b.REF2]==e["commit"])
bb=LiveBackend("omitted")
ck(live.receipt(env)["run_id"]=="123")
ck(gh.actual_reserve(env,bb)["ref"]==b.REF2)
deny(lambda:gh.actual_reserve(env,bb))
for k,v in (("RESERVATION_RECEIPT_STATE","OLD_REF"),("RESERVATION_RECEIPT_RUN","124"),("RESERVATION_RECEIPT_REF",b.REF1),("RESERVATION_RECEIPT_ATTEMPT","2"),("ASC_OWNER_UI_REVIEWED","false"),("ASC_NEW_NUMBER_EXCLUSIVE_APPROVED","false"),("RESERVATION_PROBE_VERIFIED","false"),("GITHUB_REF_PROTECTED","false"),("ASC_APPROVED_BUILD","1")):
 deny(lambda k=k,v=v:live.guard(dict(env,**{k:v}),now))
for k,v in (("RESERVATION_BUILD2_ENABLED","false"),("RESERVATION_PROBE_COMMIT","e"*40),("RESERVATION_BUILD2_COMMIT","e"*40),("RESERVATION_OLD_SEED_COMMIT","e"*40)):
 deny(lambda k=k,v=v:gh.shared(dict(env,**{k:v}),bb))
binding=dict(schema="asc-persistent-v1",role="Developer",scope="team-wide-approved-repository-target-only",key_id="ABCDEFGHIJ",issuer="11111111-2222-3333-4444-555555555555",public_key_sha256=hashlib.sha256(pub).hexdigest(),key_b64=base64.b64encode(pem).decode(),binding_reviewed_at=now-120,binding_review_until=now+300,static_approval_sha256="e"*64,target={k:e[k] for k in ("app_id","bundle","group_id","owner_tester_id")})
binding["target"].update(repository_id="22",first_release_only=True);secret=base64.b64encode(json.dumps(binding).encode()).decode()
with patch("xcode_help_probe.run",return_value=0),contextlib.redirect_stdout(io.StringIO()):
 g=live.make_gate(env,secret,e,bb,clock,setup(),Runner("XCODE_RETURNED_SUCCESS"))
 ck(isinstance(g,b.Build2Gate) and bb.creates==2)
 deny(lambda:live.make_gate(dict(env,ASC_OWNER_UI_CONTRACT_SHA256="9"*64),secret,e,bb,clock,setup(),Runner("XCODE_RETURNED_SUCCESS")))
# Real owner CLI arg mapping invokes actual guard but no GitHub/Apple/secret
# steps on bad argument. Mock native signing, only to confirm wiring.
class GateStub:
 def emit(self):return 2
with patch.dict(os.environ,dict(env,ASC_RELEASE_CREDENTIAL_B64=secret,GITHUB_TOKEN="synthetic"),clear=True),patch.object(sign.sys,"argv",["owner_signing.py","build2_upload"]),patch.object(sign,"source_gate"),patch.object(sign,"parse_secrets",return_value=(e,b"raw",b"p12","pass")),patch("github_reservation.GitHub",return_value=bb),patch("build2_live.make_gate",return_value=GateStub()) as mg,patch.object(sign,"sign") as signing,patch("time.time",return_value=now),contextlib.redirect_stdout(io.StringIO()) as so,contextlib.redirect_stderr(io.StringIO()) as se:
 rc=sign.main();assert rc==2 and mg.call_count==1 and signing.call_count==1 and isinstance(signing.call_args.kwargs["archive_gate"],GateStub),(rc,mg.call_count,signing.call_count,so.getvalue(),se.getvalue());ck(True)
with patch.dict(os.environ,env,clear=True),patch.object(sign.sys,"argv",["owner_signing.py","build2_upload_guard"]),patch.object(sign,"source_gate"),patch("build2_live.make_gate") as mg,patch.object(sign,"sign") as signing,patch("time.time",return_value=now),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
 ck(sign.main()==0 and not mg.called and not signing.called)
launcher=ROOT/"tools/build2_reserve_entry.py"
for aa,val in ((["reserve"],0),([],2),(["probe"],2)):
 with patch.object(sys,"argv",[str(launcher)]+aa),patch("github_reservation.reserve_main",return_value=0) as res:
  try:runpy.run_path(str(launcher),run_name="__main__")
  except SystemExit as x:ck(x.code==val and res.called==(val==0))
  else:raise AssertionError("launcher did not exit")
w=(ROOT/".github/workflows/owner-signing.yml").read_text()
reserve=w[w.index("  build2_reserve:"):w.index("  build2_send:")];send=w[w.index("  build2_send:"):]
ck("contents: write" in reserve and "secrets." not in reserve and "environment:" not in reserve and "tools/build2_reserve_entry.py reserve" in reserve)
ck("contents: read" in send and "contents: write" not in send and "environment: owner-release" in send and "tools/owner_signing.py build2_upload_guard" in send and "tools/owner_signing.py build2_upload" in send)
verify=w[w.index("  build2_verify:"):w.index("  build2_reserve:")]
# Execute the exact canary Python block before credentials, and confirm
# debug mode fails at the shell gate (Linux runner bash contract).
import subprocess
needle="python3 -I -u - <<'PYCODE'"
ck(needle in verify and 'test "${RUNNER_DEBUG:-}" != 1' in verify and "secrets." not in verify)
src=verify.split(needle,1)[1].split("PYCODE",1)[0]
script="\n".join(line[10:] for line in src.splitlines() if line.strip())
shell='set -euo pipefail\ntest "${RUNNER_DEBUG:-}" != 1\n'+needle+'\n'+script+'\nPYCODE\n'
for dbg,result in (("0",0),("1",1)):
 rr=subprocess.run(["bash","-c",shell],env=dict(os.environ,RUNNER_DEBUG=dbg),capture_output=True,text=True)
 ck(rr.returncode==result)
 if result==0:
  lines=rr.stdout.splitlines();ck(len(lines)==5 and lines[0].startswith("::add-mask::CANARY_DUMMY_RAW_") and lines[1].startswith("::add-mask::CANARY_DUMMY_DERIVED_") and lines[2]=="MASK_CANARY_RAW="+lines[0].split("::add-mask::",1)[1] and lines[3]=="MASK_CANARY_DERIVED="+lines[1].split("::add-mask::",1)[1] and lines[4]=="MASK_CANARY_DONE")
 else:ck(not rr.stdout)
unseeded=LiveBackend();del unseeded.refs[b.REF1]
with contextlib.redirect_stdout(io.StringIO()) as out:
 gh.diagnose_read_only(env,unseeded,mark=gh.Stage())
ck(unseeded.creates==0 and "REF1_READ ABSENT" in out.getvalue() and "REF2_READ ABSENT" in out.getvalue())
with contextlib.redirect_stdout(io.StringIO()):
 deny(lambda:gh.diagnose_read_only(dict(env,RESERVATION_OLD_SEED_BINDING_SHA256="0"*64),unseeded))
ck(unseeded.creates==0)
used=LiveBackend();used.refs[b.REF2]=e["commit"]
with contextlib.redirect_stdout(io.StringIO()) as out:
 deny(lambda:gh.diagnose_read_only(env,used))
ck(used.creates==0 and "REF2_READ EXACT_PRESENT" in out.getvalue())
launcher=ROOT/"tools/reservation_diagnostic_entry.py"
for aa,val in ((["diagnose"],0),([],2),(["reserve"],2)):
 with patch.object(sys,"argv",[str(launcher)]+aa),patch("github_reservation.diagnostic_main",return_value=0) as dd:
  try:runpy.run_path(str(launcher),run_name="__main__")
  except SystemExit as x:ck(x.code==val and dd.called==(val==0))
  else:raise AssertionError("launcher did not exit")
dw=(ROOT/".github/workflows/reservation-diagnostic.yml").read_text()
ck("contents: write" not in dw and "secrets." not in dw and "tools/reservation_diagnostic_entry.py diagnose" in dw)
ck("tools/reservation_diagnostic_entry.py diagnose" in verify and "contents: write" not in verify)
print(f"BUILD2_LIVE_WIRING_PC_PASS {n} total checks {time.perf_counter()-t0:.6f}s")
