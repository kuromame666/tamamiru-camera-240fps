"""GET-only persistent binding: synthetic key, no network or signing."""
import sys,pathlib,time,json,base64,copy,hashlib,urllib.parse,io,contextlib,subprocess
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization,hashes
from cryptography.hazmat.primitives.asymmetric import ec,utils
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.dont_write_bytecode=True
sys.path[:0]=[str(ROOT/"tools/internal_release"),str(ROOT/"tools")]
import persistent as p,owner_signing as s
from upload_policy_model import Reject
t=time.perf_counter();n=0
def ck(x):
 global n
 assert x;n+=1
def deny(f):
 global n
 try:f()
 except (Reject,s.Gate,ValueError,TypeError,KeyError,AttributeError):n+=1;return
 raise AssertionError("accepted")
enc=lambda x:base64.b64encode(x).decode()
now=1800000000;sha="a"*40
e=dict(GITHUB_REPOSITORY_OWNER="owner",GITHUB_ACTOR="owner",GITHUB_TRIGGERING_ACTOR="owner",GITHUB_REPOSITORY_OWNER_ID="11",GITHUB_ACTOR_ID="11",APPROVED_OWNER_LOGIN_SHA256=s.sha(b"owner"),APPROVED_OWNER_ID_SHA256=s.sha(b"11"),APPROVED_REPOSITORY_ID="22",GITHUB_REPOSITORY_ID="22",APPROVED_SHA=sha,APPROVED_WORKFLOW_SHA=sha,QA_APPROVED_SHA=sha,GITHUB_SHA=sha,GITHUB_WORKFLOW_SHA=sha,GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_REF="refs/heads/main",GITHUB_REF_PROTECTED="true",GITHUB_RUN_ATTEMPT="1",SETTINGS_REVIEWED="true",GITHUB_RUN_ID="123",ASC_APPROVED_RUN_ID="123",ASC_RUN_MODE=p.MODE_DIAG,ASC_APPROVED_MODE=p.MODE_DIAG,ASC_APPROVED_COMMIT=sha,ASC_RUN_APPROVAL_SHA256="b"*64,ASC_EXCLUSIVE_OPERATION_REVIEWED="true",ASC_NO_REPIN_OR_RESEND="true",ASC_APPROVED_AT=str(now-1),ASC_APPROVED_UNTIL=str(now+300),ASC_APPROVED_VERSION="0.1.0",ASC_APPROVED_BUILD="2")
key=ec.generate_private_key(ec.SECP256R1());pem=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
pub=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
binding=dict(schema="asc-persistent-v1",role="Developer",scope="team-wide-approved-repository-target-only",key_id="ABCDEFGHIJ",issuer="11111111-2222-3333-4444-555555555555",public_key_sha256=hashlib.sha256(pub).hexdigest(),key_b64=enc(pem),binding_reviewed_at=now-10,binding_review_until=now+10000,static_approval_sha256="c"*64,target=dict(repository_id="22",app_id="111",bundle="org.example.synthetic.camera",group_id="group",owner_tester_id="tester",first_release_only=True))
secret=lambda obj=binding:enc(json.dumps(obj).encode())
page=lambda data:dict(data=data,links={"next":None},meta={"paging":{"total":len(data)}})
prefix="/v1/apps/111"
data={prefix:{"data":{"type":"apps","id":"111","attributes":{"bundleId":binding["target"]["bundle"]}}},prefix+"/builds":page([]),prefix+"/buildUploads":page([]),prefix+"/betaGroups":page([{"type":"betaGroups","id":"group","attributes":{"isInternalGroup":True,"hasAccessToAllBuilds":False,"publicLinkEnabled":False}}]),"/v1/betaTesters":page([{"type":"betaTesters","id":"tester"}]),"/v1/betaGroups/group/betaTesters":page([{"type":"betaTesters","id":"tester"}])}
calls=[]
def decode(b):return base64.urlsafe_b64decode(b+"="*((-len(b))%4))
def transport(url,jwt):
 z=urllib.parse.urlsplit(url);h,b,sg=jwt.split(".");sig=decode(sg);key.public_key().verify(utils.encode_dss_signature(int.from_bytes(sig[:32],"big"),int.from_bytes(sig[32:],"big")),(h+"."+b).encode(),ec.ECDSA(hashes.SHA256()))
 payload=json.loads(decode(b));scope=z.path+("?filter[apps]=111" if z.path=="/v1/betaTesters" else "")
 ck(z.scheme=="https" and z.netloc=="api.appstoreconnect.apple.com" and payload["scope"]==["GET "+scope] and 0<payload["exp"]-payload["iat"]<=60)
 calls.append(z.path);return copy.deepcopy(data[z.path])
for run in ("123","124"):
 ee=dict(e,GITHUB_RUN_ID=run,ASC_APPROVED_RUN_ID=run)
 calls.clear()
 with patch("subprocess.Popen",side_effect=AssertionError("subprocess forbidden")),contextlib.redirect_stdout(io.StringIO()) as out:
  ck(p.diagnostic_only(ee,secret(),lambda:now,transport)==0)
 ck(len(calls)==6 and set(calls)==set(data) and out.getvalue().endswith("ASC_READ_ONLY_PREFLIGHT_PASS_NO_UPLOAD\n"))
for k,v in [("GITHUB_RUN_ATTEMPT","2"),("GITHUB_REF_PROTECTED","false"),("GITHUB_ACTOR","other"),("GITHUB_TRIGGERING_ACTOR","other"),("APPROVED_REPOSITORY_ID","99"),("ASC_APPROVED_RUN_ID","124"),("ASC_APPROVED_COMMIT","b"*40),("ASC_APPROVED_MODE",p.MODE_UPLOAD),("ASC_RUN_APPROVAL_SHA256","x"),("ASC_EXCLUSIVE_OPERATION_REVIEWED","false"),("ASC_NO_REPIN_OR_RESEND","false"),("ASC_APPROVED_AT",str(now+1)),("ASC_APPROVED_UNTIL",str(now)),("ASC_APPROVED_UNTIL",str(now+1200)),("ASC_APPROVED_BUILD","1"),("ASC_APPROVED_VERSION","9.9"),("RUNNER_DEBUG","1")]:
 deny(lambda k=k,v=v:p.load_binding(secret(),dict(e,**{k:v}),p.MODE_DIAG,now))
for k,v in [("role","Admin"),("scope","all-apps"),("public_key_sha256","a"*64),("binding_review_until",now-1),("binding_review_until",now+91*86400),("static_approval_sha256","x"),("target",dict(binding["target"],repository_id="99")),("target",dict(binding["target"],first_release_only=False)),("key_id","x"),("issuer","x")]:
 deny(lambda k=k,v=v:p.load_binding(secret(dict(binding,**{k:v})),e,p.MODE_DIAG,now))
deny(lambda:p.load_binding(secret()+"\n",e,p.MODE_DIAG,now))
deny(lambda:p.load_binding(enc(b'{"role":"Developer","role":"Admin"}'),e,p.MODE_DIAG,now))
deny(lambda:p.make_persistent_gate(e,secret(),{}))
deny(lambda:p.run_guard(dict(e,ASC_APPROVED_MODE=p.MODE_UPLOAD,ASC_RUN_MODE=p.MODE_UPLOAD),p.MODE_UPLOAD,now))
# CLI rejects persistent upload before accessing source or credentials.
with patch.object(s.sys,"argv",["owner_signing.py","persistent_upload"]),patch.object(s,"source_gate",side_effect=AssertionError("unexpected")),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
 ck(s.main()==2)
# Actual entry diagnostic refuses a signing secret, before any API.
with patch.dict(s.os.environ,dict(e,ASC_RELEASE_CREDENTIAL_B64=secret(),RELEASE_P12_B64="dummy"),clear=True),patch.object(s.sys,"argv",["owner_signing.py","asc_diagnostic_only"]),patch.object(s,"source_gate"),patch("persistent.diagnostic_only",side_effect=AssertionError("must not call")) as call,patch("time.time",return_value=now),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
 ck(s.main()==2 and not call.called)
workflow=(ROOT/".github/workflows/owner-signing.yml").read_text()
asc=workflow[workflow.index("  asc_verify:"):workflow.index("  build2_verify:")]
ck(asc.count("runs-on: ubuntu-24.04")==2 and "environment: owner-release" in asc and "needs: asc_verify" in asc)
ck("secrets.ASC_RELEASE_CREDENTIAL_B64" in asc and asc.count("secrets.")==1 and "RELEASE_P12" not in asc and "xcodebuild" not in asc and "UPLOAD_API_KEY_B64" not in workflow and "tools/owner_signing.py upload" not in workflow)
ck(asc.count("!inputs.internal_upload")==2 and "cancel-in-progress: false" in workflow)
# v3 read-only fallback and independent stage reporting.
import urllib.error
from asc_diagnostic import error_category
direct=prefix+"/buildUploads";rel=prefix+"/relationships/buildUploads";detail="/v1/buildUploads/opaque-id"
upload={"type":"buildUploads","id":"opaque-id","attributes":{"cfBundleShortVersionString":"0.1.0","cfBundleVersion":"2","createdDate":"2026-12-25T10:00:00Z","platform":"IOS","state":{"state":"PROCESSING"}}}
secret_error="SYNTHETIC_PAYLOAD_NEVER_PRINT"
def err(url,status=403,code="FORBIDDEN"):
 return urllib.error.HTTPError(url,status,secret_error,{},io.BytesIO(json.dumps({"errors":[{"status":str(status),"code":code,"detail":secret_error}]}).encode()))
def scenario(fault,expected_pass):
 calls.clear();out=io.StringIO()
 def tr(url,jwt):
  z=urllib.parse.urlsplit(url);payload=json.loads(decode(jwt.split(".")[1]))
  scope=z.path+("?filter[apps]=111" if z.path=="/v1/betaTesters" else "")
  ck(payload["scope"]==["GET "+scope]);calls.append(z.path)
  if z.path==direct:
   if fault=="401":raise err(url,401,"UNAUTHORIZED")
   if fault=="agreement":raise err(url,403,"FORBIDDEN.REQUIRED_AGREEMENTS_MISSING_OR_EXPIRED")
   if fault=="partial":
    if z.query:raise err(url)
    return {"data":[upload],"links":{"next":"https://api.appstoreconnect.apple.com"+direct+"?cursor=x"},"meta":{"paging":{"total":2}}}
   raise err(url,403,"FORBIDDEN" if fault!="unknown-code" else secret_error)
  if z.path==rel:
   if fault=="rel-forbidden":raise err(url)
   if fault=="bad-page":return {"data":[],"links":{"next":"https://evil.example/hidden"},"meta":{"paging":{"total":1}}}
   if fault=="detail" or fault=="wrong-detail" or fault=="deny-detail":
    return page([{"type":"buildUploads","id":"opaque-id"}])
   return page([])
  if z.path==detail:
   if fault=="deny-detail":raise err(url)
   return {"data":dict(upload,id="wrong-id") if fault=="wrong-detail" else upload}
  if z.path==prefix+"/betaGroups" and fault=="missing-group":return page([])
  if z.path=="/v1/betaTesters" and fault=="wrong-tester":return page([{"id":"other","type":"betaTesters"}])
  return copy.deepcopy(data[z.path])
 with contextlib.redirect_stdout(out),patch("subprocess.Popen",side_effect=AssertionError("no subprocess")):
  if expected_pass:ck(p.diagnostic_only(e,secret(),lambda:now,tr)==0)
  else:deny(lambda:p.diagnostic_only(e,secret(),lambda:now,tr))
 output=out.getvalue();ck(secret_error not in output and "opaque-id" not in output and "org.example.synthetic.camera" not in output)
 ck(("ASC_READ_ONLY_RELATIONSHIP_DIAGNOSTIC_PASS_NO_UPLOAD" in output)==expected_pass)
 ck("stage=ASC_BUILDS result=PASS count=0" in output and "stage=ASC_APP_TESTERS" in output)
 ck((rel in calls)==(fault not in {"401","partial","agreement"}))
 ck((detail in calls)==(fault in {"detail","wrong-detail","deny-detail"}))
 if fault=="missing-group":ck("/v1/betaGroups/group/betaTesters" not in calls and "result=SKIPPED" in output)
 if fault=="detail":ck("stage=ASC_UPLOAD_DETAILS result=MATCH count=1" in output)
 if fault=="unknown-code":ck("code=UNKNOWN" in output)
for f in ("empty","unknown-code","401","agreement","partial","rel-forbidden","bad-page","detail","wrong-detail","deny-detail","missing-group","wrong-tester"):
 scenario(f,f in {"empty","unknown-code"})
# Unknown/malformed/oversized/mixed bodies never emit arbitrary strings.
for raw in (b"",b"not json",b"x"*65537,b'{"errors":[{"status":"403","code":"FORBIDDEN"},{"status":"403","code":"SECRET"}]}',b'{"errors":[{"status":"401","code":"FORBIDDEN"}]}',b'{"errors":[{"status":"403","code":"FORBIDDEN","code":"SECRET"}]}'):
 ck(error_category(urllib.error.HTTPError("https://example.invalid",403,"",{},io.BytesIO(raw)))=="UNKNOWN")
print(f"PERSISTENT_DIAGNOSTIC_PC_PASS {n} checks {time.perf_counter()-t:.6f}s")
