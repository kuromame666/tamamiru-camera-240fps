"""Synthetic owner release integration; never contacts live services."""
import sys,pathlib,runpy,base64,json,copy,time,io,contextlib,unittest.mock as m
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools/internal_release"),str(ROOT/"tools")]
from operational import *
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
from upload_policy_model import Reject
import team_adapter
ns=runpy.run_path(str(ROOT/"tests/test_owner_signing.py"))
q=ns["q"];e=dict(ns["env"],GITHUB_RUN_ID="123",UPLOAD_APPROVED_RUN_ID="123",UPLOAD_MODE="internal-only-one-shot")
# Reuse exact existing scenario including fake xcode/security, alter ONLY fixture assertion.
source=(ROOT/"tests/test_owner_signing.py").read_text()
scenario=source[source.index("def scenario("):source.index('#',source.index('        ck("no upload invocation"'))]
# Keep test function only; stop at next top-level code.
import ast
tree=ast.parse(source);node=next(x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name=="scenario")
scenario="\n".join(source.splitlines()[node.lineno-1:node.end_lineno])
scenario=scenario.replace('archive_gate.local_proposal["state"]=="DIRECT_UPLOAD_TEMPLATE_NO_EXECUTOR"','archive_gate.phase=="complete"')
exec(scenario,ns)
key=ec.generate_private_key(ec.SECP256R1())
pem=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
pub=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
import hashlib
now=int(time.time())
c=dict(app_id="111",bundle=q["bundle"],group_id="group",owner_tester_id="tester",version=q["version"],build=q["build"],commit=e["GITHUB_SHA"],run_id=e["GITHUB_RUN_ID"],key_id="ABCDEFGHIJ",issuer="11111111-2222-3333-4444-555555555555",public_key_sha256=hashlib.sha256(pub).hexdigest(),approval_ref="Sentinel_"+"a"*32,observed_at=now,exception_expires_at=now+900)
c["attestations"]={k:True for k in ("developer_team_key_readback","team_scope_exception","owner_mapping_verified","protected_environment_reviewed","operator_recorded_once","operator_no_repin","same_repo_concurrency","no_other_upload","one_use_key","no_provisioning_mutation","manual_fixed_profile","no_allow_single_attempt","reexport_not_same_ipa","revoke_and_remove_secrets")}
def enc(x):return base64.b64encode(x).decode()
def inp(c):return dict(UPLOAD_CONTRACT_B64=enc(json.dumps(c).encode()),UPLOAD_API_KEY_B64=enc(pem))
def page(data):return {"data":data,"links":{"next":None},"meta":{"paging":{"total":len(data)}}}
prefix="/v1/apps/111"
def items():return {prefix:{"data":{"type":"apps","id":"111","attributes":{"bundleId":q["bundle"]}}},prefix+"/builds":page([]),prefix+"/buildUploads":page([]),prefix+"/betaGroups":page([{"type":"betaGroups","id":"group","attributes":{"isInternalGroup":True,"hasAccessToAllBuilds":False,"publicLinkEnabled":False}}]),"/v1/betaTesters":page([{"type":"betaTesters","id":"tester"}]),"/v1/betaGroups/group/betaTesters":page([{"type":"betaTesters","id":"tester"}])}
count=0;t=time.perf_counter()
def ck(v):
 global count
 assert v
 count+=1
def deny(f):
 global count
 try:f()
 except (Reject,sign.Gate,ValueError,KeyError):count+=1;return
 raise AssertionError("accepted")
class Runner:
 def __init__(self,status):self.calls=[];self.status=status
 def run_upload(self,argv):
  self.calls.append(argv);ck("-allowProvisioningUpdates" not in argv)
  opts=plistlib.loads(pathlib.Path(argv[argv.index("-exportOptionsPlist")+1]).read_bytes())
  ck(opts["destination"]=="upload" and opts["testFlightInternalTestingOnly"] is True and opts["manageAppVersionAndBuildNumber"] is False)
  ck(pathlib.Path(argv[argv.index("-authenticationKeyPath")+1]).stat().st_mode&0o777==0o600)
  return self.status
for status in ("XCODE_RETURNED_SUCCESS","XCODE_EXIT_FAILURE","XCODE_REJECTED_OR_UNKNOWN"):
 for fault in (None,"archive-mutation","embedded","entitlement","leaf","cleanup"):
  db=items();r=Runner(status)
  transport=lambda url,jwt:copy.deepcopy(db[team_adapter.urllib.parse.urlsplit(url).path])
  with m.patch("xcode_help_probe.run",return_value=0):
   gate=make_gate(e,inp(c),q,lambda:int(time.time()),transport,r)
  ns["scenario"](fault,gate)
  ck(len(r.calls)==(1 if fault in (None,"cleanup") else 0))
  if fault is None:
   out=io.StringIO()
   with contextlib.redirect_stdout(out):ck(gate.emit()==2)
   ck(status in out.getvalue() and "NO_APPLE_RECORD_OBSERVED" in out.getvalue() and q["bundle"] not in out.getvalue())
for field in ("run_id","commit","bundle","version","build","public_key_sha256","approval_ref","observed_at","exception_expires_at"):
 cc=copy.deepcopy(c);cc[field]="wrong"
 with m.patch("xcode_help_probe.run",return_value=0):deny(lambda:make_gate(e,inp(cc),q,lambda:int(time.time()),lambda *_:None,Runner("XCODE_EXIT_FAILURE")))
for field in c["attestations"]:
 cc=copy.deepcopy(c);cc["attestations"][field]=False
 deny(lambda:make_gate(e,inp(cc),q,lambda:int(time.time())))
for field in ("UPLOAD_APPROVED_RUN_ID","GITHUB_RUN_ATTEMPT","GITHUB_REF_PROTECTED","UPLOAD_MODE"):
 deny(lambda:preguard(dict(e,**{field:"wrong"})))
with m.patch("xcode_help_probe.run",return_value=2):deny(lambda:make_gate(e,inp(c),q,lambda:int(time.time())))
print(f"OPERATIONAL_RELEASE_PC_PASS {count} checks {time.perf_counter()-t:.6f}s")
before=count
# Adapted CLI contract: legacy one-shot upload is deliberately disabled.
# Original synthetic adapter/function coverage above is unchanged.
for mode in ("sign","upload","upload_guard","persistent_upload"):
 env=dict(e,**ns["inputs"])
 if mode!="sign":env.update(inp(c))
 out=io.StringIO();err=io.StringIO()
 with m.patch.dict(os.environ,env,clear=True),m.patch.object(sign,"source_gate") as source,m.patch.object(sign,"sign") as sg,m.patch("operational.make_gate") as mg,m.patch.object(sys,"argv",["owner_signing.py",mode]),contextlib.redirect_stdout(out),contextlib.redirect_stderr(err),m.patch("signal.signal"):
  result=sign.main()
  ck(all(k not in os.environ for k in UPLOAD_SECRETS))
  ck(not mg.called and sg.called==(mode=="sign") and source.called==(mode=="sign"))
  if mode=="sign":ck(sg.call_args.kwargs["archive_gate"] is None and result==0)
  else:ck(result==2)
print(f"CLI_MODE_PC_PASS {count-before} checks")
from xcode_help_probe import manual_help_verified
phrase="Allow xcodebuild to communicate with the Apple Developer website. For automatically signed targets, xcodebuild will create and update profiles, app IDs, and certificates. For manually signed targets, xcodebuild will download missing or updated provisioning profiles. Requires a developer account to have been added in Xcode's Accounts settings or an App Store Connect authentication key to be specified via the -authenticationKeyPath, -authenticationKeyID, and -authenticationKeyIssuerID parameters."
auth="specifies the path to an authentication key issued by App Store Connect. If specified, xcodebuild will authenticate with the Apple Developer website using this credential. The -authenticationKeyID and -authenticationKeyIssuerID parameters are required."
helptext="  -allowProvisioningUpdates  "+phrase+"\n  -authenticationKeyPath  "+auth+"\n  -authenticationKeyID  synthetic heading\n  -authenticationKeyIssuerID  synthetic heading\n  -anotherOption  example"
ck(manual_help_verified(helptext))
ck(manual_help_verified(helptext.replace("Xcode's","Xcode’s")))
# Historical pre-Mac assumption is NOT the observed literal. Keep it as a rejection.
old=helptext.replace("Accounts settings","Accounts preference pane").replace("to be specified via the","to be supplied with the")
for changed in (old,helptext.replace("download missing or updated provisioning profiles","create certificates"),helptext.replace("create and update profiles","download profiles"),helptext.replace("-authenticationKeyIssuerID parameters are required","-authenticationKeyIssuerID parameters are optional"),helptext.replace("-authenticationKeyIssuerID  synthetic heading","-unknown  synthetic heading"),helptext.replace("parameters.","parameters. Other mutation permitted."),helptext+"\n"+helptext,helptext.replace("App Store Connect. If specified","a different service. If specified"),helptext.replace("authenticat"+"e with the Apple Developer website","authenticat"+"e with another website"),helptext.replace("-authenticationKeyPath  "+auth,"-authenticationKeyPath  generic text")):
 ck(not manual_help_verified(changed))
for age in (61,600,1199,1200,1201):
 fixed=int(time.time());cc=copy.deepcopy(c);cc["observed_at"]=fixed-age;cc["exception_expires_at"]=cc["observed_at"]+1200
 with m.patch("xcode_help_probe.run",return_value=0):
  if age<1200:ck(make_gate(e,inp(cc),q,lambda:fixed) is not None)
  else:deny(lambda:make_gate(e,inp(cc),q,lambda:fixed))
print("MANUAL_HELP_AND_OWNER_EXPIRY_PC_PASS")

from direct_upload import issue_operational
proof={k:True for k in ("native_archive_metadata_verified","native_archive_signature_verified","local_ipa_verified","same_archive_verified","source_run_verified","manual_help_verified","owner_grant_verified")}
for field in proof:
 deny(lambda:issue_operational({}, {}, (),dict(proof,**{field:False})))
print("LIVE_ISSUANCE_PROOF_REJECT_PASS 7 checks")

# Reproduce macOS ancestor alias without needing Darwin. The freshly created
# root alone is canonicalized; a supplied archive path/child symlink is rejected.
import tempfile
from archive_gate import fingerprint
with tempfile.TemporaryDirectory() as outer:
 root=sign.canonical_created_temp(outer);real=root/"real";real.mkdir();alias=root/"alias";alias.symlink_to(real,target_is_directory=True)
 with tempfile.TemporaryDirectory(dir=alias) as td:
  raw=pathlib.Path(td);assert raw.resolve()!=raw
  canonical=sign.canonical_created_temp(raw);ck(canonical==raw.resolve())
  a=canonical/"archive";a.mkdir();(a/"file").write_bytes(b"dummy")
  ck(isinstance(fingerprint(a),str));deny(lambda:fingerprint(raw/"archive"))
  (a/"child-link").symlink_to(a/"file");deny(lambda:fingerprint(a))
 link=root/"root-link";link.symlink_to(real,target_is_directory=True);deny(lambda:sign.canonical_created_temp(link))
 # Run real sign fake commands and upload hook under aliased TMPDIR.
 db=items();r=Runner("XCODE_EXIT_FAILURE")
 with m.patch.object(tempfile,"tempdir",str(alias)),m.patch("xcode_help_probe.run",return_value=0):
  gate=make_gate(e,inp(c),q,lambda:int(time.time()),lambda url,jwt:copy.deepcopy(db[team_adapter.urllib.parse.urlsplit(url).path]),r)
  ns["scenario"](None,gate)
 ck(len(r.calls)==1)
print("CANONICAL_TEMP_ALIAS_PC_PASS 6 checks")
# Actual production CLI temp creation under a symlinked ancestor: native signer
# is mocked only to inspect trusted root passed to it, with no service calls.
with tempfile.TemporaryDirectory() as outer:
 canonical=sign.canonical_created_temp(outer);real=canonical/"real";real.mkdir();alias=canonical/"alias";alias.symlink_to(real,target_is_directory=True)
 with m.patch.object(tempfile,"tempdir",str(alias)),m.patch.dict(os.environ,dict(e,**ns["inputs"]),clear=True),m.patch.object(sign,"source_gate"),m.patch.object(sign,"sign") as sg,m.patch.object(sys,"argv",["owner_signing.py","sign"]),m.patch("signal.signal"),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
  ck(sign.main()==0);root=sg.call_args.args[5];ck(root.is_absolute() and root.resolve()==root and root.parent==real)
print("CLI_CANONICAL_TEMP_ALIAS_PC_PASS 2 checks")
