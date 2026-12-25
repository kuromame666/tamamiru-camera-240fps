"""Offline exact follow-up adversaries; synthetic key and provider only."""
import sys,pathlib,copy,time,json,base64,hashlib,urllib.parse,urllib.error,io,contextlib,tempfile,plistlib
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization,hashes
from cryptography.hazmat.primitives.asymmetric import ec,utils
ROOT=pathlib.Path(__file__).resolve().parents[1];sys.dont_write_bytecode=True
sys.path[:0]=[str(ROOT/"tools/internal_release"),str(ROOT/"tools")]
import owner_signing as sign,followup_reservation as r,followup_release as f
from github_reservation import REF1,REF2,PROBE,seed_binding
from upload_policy_model import Reject
from archive_gate import fingerprint
from persistent import run_guard,MODE_UPLOAD
from team_adapter import TARGET,load_key
now=1800000000;clock=lambda:now;t0=time.perf_counter();n=0
def ck(x):
 global n
 assert x;n+=1
def deny(fn):
 global n
 try:fn()
 except (Reject,sign.Gate,ValueError,TypeError,KeyError,AttributeError,AssertionError):n+=1;return
 raise AssertionError("accepted")
enc=lambda x:base64.b64encode(x).decode()
sha="a"*40;old="b"*40;historical="c"*40;probe="d"*40;sdk="e"*40
e=dict(GITHUB_REPOSITORY_OWNER="owner",GITHUB_ACTOR="owner",GITHUB_TRIGGERING_ACTOR="owner",GITHUB_REPOSITORY_OWNER_ID="11",GITHUB_ACTOR_ID="11",APPROVED_OWNER_LOGIN_SHA256=sign.sha(b"owner"),APPROVED_OWNER_ID_SHA256=sign.sha(b"11"),APPROVED_REPOSITORY_ID="22",GITHUB_REPOSITORY_ID="22",APPROVED_SHA=sha,APPROVED_WORKFLOW_SHA=sha,QA_APPROVED_SHA=sha,GITHUB_SHA=sha,GITHUB_WORKFLOW_SHA=sha,GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_REF="refs/heads/main",GITHUB_REF_PROTECTED="true",GITHUB_RUN_ATTEMPT="1",SETTINGS_REVIEWED="true",GITHUB_RUN_ID="123",GITHUB_REPOSITORY="owner/repo",
 FOLLOWUP_BUILD3_ENABLED="true",FOLLOWUP_BUILD3_COMMIT=sha,FOLLOWUP_BUILD3_APPROVAL_SHA256="a"*64,FOLLOWUP_SDK_EVIDENCE_SHA256="b"*64,FOLLOWUP_SDK_PRODUCT_SHA256=r.product_digest(),FOLLOWUP_SDK_RUN_ID="42",FOLLOWUP_SDK_COMMIT=sdk,RESERVATION_BUILD2_ENABLED="false",RESERVATION_PROBE_ENABLED="false",RESERVATION_RULESET_ID="4",RESERVATION_POLICY_UI_SHA256="c"*64,RESERVATION_PROBE_COMMIT=probe,RESERVATION_PROBE_EVIDENCE_SHA256="d"*64,RESERVATION_PROBE_VERIFIED="true",RESERVATION_OLD_SEED_COMMIT=old,RESERVATION_OLD_SEED_HISTORICAL_COMMIT=historical,RESERVATION_BUILD2_APPROVAL_SHA256="e"*64,RESERVATION_BUILD2_COMMIT=old,
 ASC_RUN_MODE=f.MODE,ASC_APPROVED_MODE=f.MODE,ASC_APPROVED_RUN_ID="123",ASC_APPROVED_COMMIT=sha,ASC_APPROVED_VERSION="0.1.0",ASC_APPROVED_BUILD="3",ASC_RUN_APPROVAL_SHA256="f"*64,ASC_APPROVED_AT=str(now-10),ASC_APPROVED_UNTIL=str(now+100),ASC_OWNER_UI_OBSERVED_AT=str(now-15),ASC_OWNER_UI_EVIDENCE_SHA256="0"*64,FOLLOWUP_PRIOR_RECEIPT_SHA256="1"*64,FOLLOWUP_STATIC_APPROVAL_SHA256="2"*64,
 ASC_EXCLUSIVE_OPERATION_REVIEWED="true",ASC_NO_REPIN_OR_RESEND="true",ASC_OWNER_UI_REVIEWED="true",ASC_NEW_NUMBER_EXCLUSIVE_APPROVED="true",FOLLOWUP_CREDENTIAL_REUSE_APPROVED="true",FOLLOWUP_KNOWN_HISTORY_403_APPROVED="true",
 RESERVATION_RECEIPT_STATE="NEW_REF_CONFIRMED",RESERVATION_RECEIPT_REF=r.REF3,RESERVATION_RECEIPT_COMMIT=sha,RESERVATION_RECEIPT_RUN="123",RESERVATION_RECEIPT_ATTEMPT="1")
e["RESERVATION_OLD_SEED_BINDING_SHA256"]=seed_binding(e,old,historical)
key=ec.generate_private_key(ec.SECP256R1());pem=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption());pub=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
binding=dict(schema="asc-persistent-v1",role="Developer",scope="team-wide-approved-repository-target-only",key_id="ABCDEFGHIJ",issuer="11111111-2222-3333-4444-555555555555",public_key_sha256=hashlib.sha256(pub).hexdigest(),key_b64=enc(pem),binding_reviewed_at=now-100,binding_review_until=now+10000,static_approval_sha256=e["FOLLOWUP_STATIC_APPROVAL_SHA256"],target=dict(repository_id="22",app_id="111",bundle="org.example.synthetic.camera",group_id="group",owner_tester_id="tester",first_release_only=True))
secret=lambda c=binding:enc(json.dumps(c).encode("utf-8"))
e["FOLLOWUP_CREDENTIAL_BINDING_SHA256"]=f.credential_digest(binding)
expected={k:binding["target"][k] for k in ("app_id","bundle","group_id","owner_tester_id")};expected.update(version="0.1.0",build="3",commit=sha,run_id="123")
record=f.owner_record(expected,e);e["ASC_OWNER_UI_CONTRACT_SHA256"]=r.digest(record)
e.update(ASC_PREFLIGHT_STATE="OLD2_INTERNAL_TARGET3_ABSENT",ASC_PREFLIGHT_COMMIT=sha,ASC_PREFLIGHT_RUN="123",ASC_PREFLIGHT_ATTEMPT="1",ASC_PREFLIGHT_AT=str(now-1),ASC_PREFLIGHT_UNTIL=e["ASC_APPROVED_UNTIL"],ASC_PREFLIGHT_CONTRACT_SHA256=e["ASC_OWNER_UI_CONTRACT_SHA256"])
loaded,fields,actual=f.load_followup(secret(),e,now)
ck(loaded==expected and actual==pem and dict(fields)["_credential_mode"]=="persistent-followup")
ck(binding["target"]["first_release_only"] is True)
for k,v in [("ASC_APPROVED_BUILD","1"),("ASC_APPROVED_BUILD","2"),("ASC_APPROVED_BUILD","03"),("ASC_APPROVED_VERSION","0.1.1"),("ASC_RUN_MODE",MODE_UPLOAD),("ASC_APPROVED_MODE",MODE_UPLOAD),("GITHUB_RUN_ATTEMPT","2"),("GITHUB_ACTOR","other"),("GITHUB_TRIGGERING_ACTOR","other"),("GITHUB_REF_PROTECTED","false"),("ASC_APPROVED_RUN_ID","124"),("ASC_APPROVED_COMMIT",old),("ASC_APPROVED_UNTIL",str(now)),("ASC_OWNER_UI_OBSERVED_AT",str(now-1200)),("FOLLOWUP_CREDENTIAL_REUSE_APPROVED","false"),("ASC_EXCLUSIVE_OPERATION_REVIEWED","false"),("ASC_NO_REPIN_OR_RESEND","false"),("FOLLOWUP_BUILD3_ENABLED","false"),("FOLLOWUP_SDK_PRODUCT_SHA256","9"*64),("RESERVATION_BUILD2_ENABLED","true"),("RESERVATION_PROBE_ENABLED","true"),("RESERVATION_RECEIPT_REF",REF2),("RESERVATION_RECEIPT_RUN","124"),("RESERVATION_RECEIPT_ATTEMPT","2"),("FOLLOWUP_CREDENTIAL_BINDING_SHA256","3"*64),("FOLLOWUP_STATIC_APPROVAL_SHA256","4"*64),("RUNNER_DEBUG","1")]:
 deny(lambda k=k,v=v:f.load_followup(secret(),dict(e,**{k:v}),now))
for k,v in [("role","Admin"),("scope","all-apps"),("key_id","ZYXWVUTSRQ"),("public_key_sha256","3"*64),("static_approval_sha256","3"*64),("binding_review_until",now-1),("binding_review_until",now+91*86400),("target",dict(binding["target"],first_release_only=False)),("target",dict(binding["target"],app_id="222")),("target",dict(binding["target"],repository_id="99"))]:
 deny(lambda k=k,v=v:f.load_followup(secret(dict(binding,**{k:v})),e,now))
deny(lambda:run_guard(dict(e,ASC_APPROVED_MODE=MODE_UPLOAD,ASC_RUN_MODE=MODE_UPLOAD),MODE_UPLOAD,now,allow_build2=True))
for field in ("ui_group_evidence_sha256","prior_receipt_sha256","credential_binding_sha256","sdk_product_sha256","run_approval_sha256"):
 deny(lambda field=field:f.owner_review(expected,dict(record,**{field:"9"*64}),e,now))
# Fake GitHub exclusively reserves REF3; never recreates or mutates old tags.
class GH:
 def __init__(self,occupied=False,fail=False):
  self.refs={REF1:old,REF2:old,PROBE:probe};self.created=[];self.fail=fail;self.bypass=[]
  if occupied:self.refs[r.REF3]=sha
 def repository_id(self):return "22"
 def read_policy(self,rule):return {"id":4,"target":"tag","source_type":"Repository","enforcement":"active","bypass_actors":self.bypass,"conditions":{"ref_name":{"include":["refs/tags/camera-consumed-*"],"exclude":[]}},"rules":[{"type":"update"},{"type":"deletion"}]}
 def read_commit(self,commit):return 200,{"sha":commit}
 def read_ref(self,ref):return (200,{"ref":ref,"object":{"type":"commit","sha":self.refs[ref]}}) if ref in self.refs else (404,{})
 def create_ref(self,ref,commit):
  self.created.append(ref)
  if self.fail:return 422,{}
  if ref in self.refs:return 422,{}
  self.refs[ref]=commit;return self.read_ref(ref)[0]+1,self.read_ref(ref)[1]
backend=GH();ck(r.check(e,backend,unreserved=True)==(4,e["RESERVATION_POLICY_UI_SHA256"],old));ck(not backend.created)
ck(r.reserve(e,backend,clock)==r.receipt(e) and backend.created==[r.REF3])
deny(lambda:r.reserve(e,backend,clock));ck(backend.created==[r.REF3])
for ref in (REF1,REF2,PROBE):
 b=GH();del b.refs[ref];deny(lambda b=b:r.reserve(e,b,clock));ck(not b.created)
b=GH();b.bypass=[{"actor_id":1}];deny(lambda:r.reserve(e,b,clock));ck(not b.created)
b=GH(fail=True);deny(lambda:r.reserve(e,b,clock));ck(b.created==[r.REF3])
real=r.FollowupGitHub("owner/repo","dummy",write=False)
deny(lambda:real.create_ref(r.REF3,sha))
real=r.FollowupGitHub("owner/repo","dummy",write=True)
for ref in (REF1,REF2,PROBE):deny(lambda ref=ref:real.create_ref(ref,sha))
deny(lambda:real.probe_update(sha));deny(lambda:real.probe_delete())
# Read-only fake ASC exact app and old2, scoped JWT checked for every call.
page=lambda data:dict(data=data,links={"next":None},meta={"paging":{"total":len(data)}})
prefix="/v1/apps/111";direct=prefix+"/buildUploads";rel=prefix+"/relationships/buildUploads"
oldrow={"id":"old2","type":"builds","attributes":{"version":"2","buildAudienceType":"INTERNAL_ONLY","processingState":"VALID","expired":False}}
data={prefix:{"data":{"type":"apps","id":"111","attributes":{"bundleId":expected["bundle"]}}},prefix+"/builds":page([oldrow]),"/v1/builds/old2/preReleaseVersion":{"data":{"id":"pr","type":"preReleaseVersions","attributes":{"version":"0.1.0","platform":"IOS"}}},direct:page([]),rel:page([]),prefix+"/betaGroups":page([{"type":"betaGroups","id":"group","attributes":{"isInternalGroup":True,"hasAccessToAllBuilds":False,"publicLinkEnabled":False}}]),"/v1/betaTesters":page([{"type":"betaTesters","id":"tester"}]),"/v1/betaGroups/group/betaTesters":page([{"type":"betaTesters","id":"tester"}])}
def b64(x):return base64.urlsafe_b64decode(x+"="*((-len(x))%4))
def transport(fault=None,post=False):
 def tr(url,jwt):
  u=urllib.parse.urlsplit(url);h,b,sg=jwt.split(".");sig=b64(sg)
  key.public_key().verify(utils.encode_dss_signature(int.from_bytes(sig[:32],"big"),int.from_bytes(sig[32:],"big")),(h+"."+b).encode(),ec.ECDSA(hashes.SHA256()))
  body=json.loads(b64(b));scope=u.path+("?filter[apps]=111" if u.path=="/v1/betaTesters" else "")
  ck(body["scope"]==["GET "+scope] and body["exp"]-body["iat"]<=60)
  if u.path in (direct,rel) and fault in ("double403","401","partial","agreement"):
   if fault=="partial" and u.path==direct and not u.query:return dict(data=[{"type":"buildUploads","id":"old-upload"}],links={"next":f.ORIGIN+direct+"?cursor=x"},meta={"paging":{"total":2}})
   if fault=="partial" and u.path==rel:raise AssertionError("fallback after partial")
   code="FORBIDDEN.REQUIRED_AGREEMENTS_MISSING_OR_EXPIRED" if fault=="agreement" else "UNKNOWN";status=401 if fault=="401" else 403
   raise urllib.error.HTTPError(url,status,"RAW_SECRET_ERROR",{},io.BytesIO(json.dumps({"errors":[{"status":str(status),"code":code}]}).encode()))
  if u.path=="/v1/builds/new3/preReleaseVersion":
   return copy.deepcopy(data["/v1/builds/old2/preReleaseVersion"])
  val=copy.deepcopy(data[u.path])
  if u.path==prefix+"/builds":
   if fault=="missing2":return page([])
   if fault=="new3" or post:val=page([oldrow,{**oldrow,"id":"new3","attributes":dict(oldrow["attributes"],version="3")}])
   if fault=="wrong-audience":val["data"][0]["attributes"]["buildAudienceType"]="APP_STORE_ELIGIBLE"
   if fault=="wrong-state":val["data"][0]["attributes"]["processingState"]="PROCESSING"
   if fault=="expired":val["data"][0]["attributes"]["expired"]=True
   if fault=="partial-builds":val["meta"]["paging"]["total"]=2
  if u.path=="/v1/builds/old2/preReleaseVersion" and fault=="wrong-marketing":val["data"]["attributes"]["version"]="0.2.0"
  if u.path=="/v1/builds/old2/preReleaseVersion" and fault=="wrong-platform":val["data"]["attributes"]["platform"]="MAC_OS"
  if u.path==prefix+"/betaGroups" and fault=="external":val["data"][0]["attributes"]["isInternalGroup"]=False
  if u.path=="/v1/betaTesters" and fault=="other-tester":val["data"].append({"type":"betaTesters","id":"other"});val["meta"]["paging"]["total"]=2
  if u.path==direct and fault=="history3":return page([{"type":"buildUploads","id":"upload3","attributes":{"cfBundleShortVersionString":"0.1.0","cfBundleVersion":"3","createdDate":"2026-12-25T10:00:00Z","platform":"IOS","state":{"state":"COMPLETE"}}}])
  return val
 return tr
def api(fault=None,env=e,rec=record):
 return f.Build3ASC(fields,load_key(pem,binding["public_key_sha256"]),clock,transport(fault)).initial3(expected,rec,env)
with contextlib.redirect_stdout(io.StringIO()) as out:
 ck(api()["history"]=="DIRECT_TARGET_ABSENT");ck(api("double403")["history"]=="UNKNOWN_DUAL_403_EXPLICIT_FOLLOWUP")
 for fault in ("401","partial","agreement","missing2","new3","wrong-audience","wrong-state","expired","partial-builds","wrong-marketing","wrong-platform","external","other-tester","history3"):
  deny(lambda fault=fault:api(fault))
 no=dict(e,FOLLOWUP_KNOWN_HISTORY_403_APPROVED="false");nr=f.owner_record(expected,no);no["ASC_OWNER_UI_CONTRACT_SHA256"]=r.digest(nr);no["ASC_PREFLIGHT_CONTRACT_SHA256"]=no["ASC_OWNER_UI_CONTRACT_SHA256"]
 deny(lambda:api("double403",no,nr))
ck("RAW_SECRET_ERROR" not in out.getvalue())
with contextlib.redirect_stdout(io.StringIO()):
 postapi=f.Build3ASC(fields,load_key(pem,binding["public_key_sha256"]),clock,transport(post=True))
 ck(postapi.builds(post=True)=={"2":"VALID","3":"VALID"})

# Real entrypoint shared GET-only path before any reservation.
pre={k:v for k,v in e.items() if not k.startswith("RESERVATION_RECEIPT_") and not k.startswith("ASC_PREFLIGHT_")}
with contextlib.redirect_stdout(io.StringIO()):
 b=GH();proof=f.read_only_preflight(pre,secret(),b,clock,transport())
 ck(not b.created and r.REF3 not in b.refs and proof["contract_sha256"]==e["ASC_OWNER_UI_CONTRACT_SHA256"])
 for fault in ("missing2","new3","wrong-audience","wrong-marketing","wrong-platform","401","partial","external","other-tester"):
  b=GH();deny(lambda b=b,fault=fault:f.read_only_preflight(pre,secret(),b,clock,transport(fault)));ck(not b.created and r.REF3 not in b.refs)
 for k,v in [("ASC_PREFLIGHT_STATE","UNKNOWN"),("ASC_PREFLIGHT_RUN","124"),("ASC_PREFLIGHT_COMMIT",old),("ASC_PREFLIGHT_ATTEMPT","2"),("ASC_PREFLIGHT_AT",str(now-1200)),("ASC_PREFLIGHT_AT",str(now+1)),("ASC_PREFLIGHT_UNTIL",str(now)),("ASC_PREFLIGHT_CONTRACT_SHA256","")]:
  b=GH();deny(lambda b=b,k=k,v=v:r.reserve(dict(e,**{k:v}),b,clock));ck(not b.created)
 b=GH();deny(lambda:r.reserve(pre,b,clock));ck(not b.created)
 deny(lambda:f.guard(dict(e,ASC_PREFLIGHT_CONTRACT_SHA256="9"*64),now))
# Exact native archive callback analog; no actual native executable or upload.
class Runner:
 def __init__(self):self.calls=[]
 def run_upload(self,argv):
  self.calls.append(argv);opts=plistlib.loads(pathlib.Path(argv[argv.index("-exportOptionsPlist")+1]).read_bytes())
  ck(opts["destination"]=="upload" and opts["testFlightInternalTestingOnly"] is True and opts["manageAppVersionAndBuildNumber"] is False and "-allowProvisioningUpdates" not in argv)
  return "XCODE_RETURNED_SUCCESS"
q={**expected,"team":"ABCDEFGHIJ","profile_uuid":"11111111-2222-3333-4444-555555555555"}
contract={k:q[k] for k in ("bundle","team","profile_uuid","version","build")};contract["leaf_sha1"]="A"*40
opts={"method":"app-store-connect","destination":"export","testFlightInternalTestingOnly":True,"signingStyle":"manual","teamID":q["team"],"manageAppVersionAndBuildNumber":False,"provisioningProfiles":{q["bundle"]:q["profile_uuid"]},"signingCertificate":contract["leaf_sha1"]}
with tempfile.TemporaryDirectory() as td,contextlib.redirect_stdout(io.StringIO()):
 d=pathlib.Path(td).resolve();archive=d/"archive";archive.mkdir();(archive/"content").write_bytes(b"synthetic archive");ipa=d/"app.ipa";ipa.write_bytes(b"synthetic");opt=d/"ExportOptions.plist";opt.write_bytes(plistlib.dumps(opts))
 runner=Runner();gate=f.Build3Gate(q,fields,pem,e,clock,transport(),runner,record,GH(occupied=True))
 gate.preflight();gate.before_archive_validation(archive);gate.after_archive(archive,contract);gate.after_export(archive)
 gate.verified(archive,opt,ipa,contract);gate.after_cleanup();ck(len(runner.calls)==1 and gate.result=="XCODE_RETURNED_SUCCESS");ck(gate.emit()==2)
 deny(lambda:gate.verified(archive,opt,ipa,contract));ck(len(runner.calls)==1)
 # Policy metadata mismatch after genuine callback must reject before upload.
 for bad in (dict(opts,testFlightInternalTestingOnly=False),dict(opts,manageAppVersionAndBuildNumber=True)):
  opt.write_bytes(plistlib.dumps(bad));run=Runner();g=f.Build3Gate(q,fields,pem,e,clock,transport(),run,record,GH(occupied=True))
  g.preflight();g.before_archive_validation(archive);g.after_archive(archive,contract);g.after_export(archive);deny(lambda:g.verified(archive,opt,ipa,contract));ck(not run.calls)
w=(ROOT/".github/workflows/followup-signing.yml").read_text()
verify=w[w.index("  followup_verify:"):w.index("  followup_asc_preflight:")];asc=w[w.index("  followup_asc_preflight:"):w.index("  followup_reserve:")];reserve=w[w.index("  followup_reserve:"):w.index("  followup_send:")];send=w[w.index("  followup_send:"):]
ck("contents: write" in reserve and "secrets." not in reserve and "environment:" not in reserve and "tools/followup_release_entry.py reserve" in reserve)
ck("contents: read" in send and "contents: write" not in send and "environment: owner-release" in send and send.count("runs-on: macos-26-intel")==1)
ck("secrets.RELEASE_BUILD" not in w and "secrets.ASC_RELEASE_CREDENTIAL_B64" in send and "secrets." not in verify and "concurrency:" in w and "cancel-in-progress: false" in w)
ck("tools/followup_release_entry.py guard" in send and "tools/followup_release_entry.py send" in send and w.count("github.run_attempt == 1")==4)
ck("environment: owner-release" in asc and "runs-on: ubuntu-24.04" in asc and "contents: write" not in asc and asc.count("secrets.")==1 and "secrets.ASC_RELEASE_CREDENTIAL_B64" in asc and "asc-preflight" in asc and "asc-guard" in asc)
ck("needs.followup_asc_preflight.result == 'success'" in reserve and "needs.followup_asc_preflight.result == 'success'" in send and "ASC_PREFLIGHT_CONTRACT_SHA256" in reserve and "ASC_PREFLIGHT_CONTRACT_SHA256" in send)
# Exercise actual dedicated CLI: pre-secret guard, synthetic send wiring,
# stale metadata/old secret rejection, and no key on the reserve path.
import followup_release_entry as entry,os
class FakeGate:
 def emit(self):return 2
with patch.dict(os.environ,e,clear=True),patch.object(entry.sys,"argv",["entry","guard"]),patch.object(sign,"source_gate"),patch.object(entry.time,"time",return_value=now),patch.object(sign,"parse_secrets") as parse,contextlib.redirect_stdout(io.StringIO()) as stdout:
 ck(entry.main()==0 and not parse.called and "FOLLOWUP_OWNER_RUN_GATE_PASS" in stdout.getvalue())
for action,extra in [("guard",{"ASC_RELEASE_CREDENTIAL_B64":"SECRET"}),("reserve",{"RELEASE_P12_B64":"SECRET"}),("send",{"RELEASE_BUILD":"2"})]:
 with patch.dict(os.environ,dict(e,**extra),clear=True),patch.object(entry.sys,"argv",["entry",action]),patch.object(sign,"source_gate"),patch.object(entry.time,"time",return_value=now),patch.object(sign,"parse_secrets") as parse,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
  ck(entry.main()==2 and not parse.called)
with patch.dict(os.environ,dict(pre,ASC_RELEASE_CREDENTIAL_B64=secret(),GITHUB_TOKEN="synthetic",GITHUB_OUTPUT="/dev/null"),clear=True),patch.object(entry.sys,"argv",["entry","asc-preflight"]),patch.object(sign,"source_gate"),patch.object(entry.time,"time",return_value=now),patch.object(sign,"parse_secrets") as parse,patch("followup_release.read_only_preflight",return_value=proof) as read,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
 ck(entry.main()==0 and read.call_count==1 and not parse.called)
with patch.dict(os.environ,dict(pre,ASC_RELEASE_CREDENTIAL_B64=secret(),RELEASE_P12_B64="NO"),clear=True),patch.object(entry.sys,"argv",["entry","asc-preflight"]),patch.object(sign,"source_gate"),patch.object(entry.time,"time",return_value=now),patch("followup_release.read_only_preflight") as read,contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
 ck(entry.main()==2 and not read.called)
safe_env=dict(e,ASC_RELEASE_CREDENTIAL_B64=secret(),GITHUB_TOKEN="synthetic-token")
safe_env.update({k:"synthetic" for k in sign.SECRET_KEYS if k!="RELEASE_BUILD"})
with patch.dict(os.environ,safe_env,clear=True),patch.object(entry.sys,"argv",["entry","send"]),patch.object(sign,"source_gate"),patch.object(sign,"parse_secrets",return_value=(q,b"raw",b"p12","pw")) as parse,patch("followup_release.make_gate",return_value=FakeGate()) as mk,patch.object(sign,"sign") as signing,patch.object(entry.signal,"signal"),patch.object(entry.time,"time",return_value=now),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
 ck(entry.main()==2 and parse.call_count==mk.call_count==signing.call_count==1 and parse.call_args.args[0]["RELEASE_BUILD"]=="3")
 ck(mk.call_args.args[1]==secret() and mk.call_args.args[3].followup_write is False)
print(f"FOLLOWUP_BUILD3_OFFLINE_PASS {n} checks {time.perf_counter()-t0:.6f}s; synthetic provider/key/runner only")
