"""Persistent Team credential bound to one protected repository/app.
No credential is read from ordinary repo secrets or public workflow inputs.
"""
import json,re,time
import owner_signing as sign
from operational import blob,unique
from team_adapter import load_key,ReadOnlyASC,https_get,valid_id,KEY,ISSUER,TARGET
from upload_policy_model import need
SECRET="ASC_RELEASE_CREDENTIAL_B64"
MODE_DIAG="asc-diagnostic-only"
MODE_UPLOAD="internal-upload"
REVIEW_SECONDS=90*86400
RUN_SECONDS=1200

def run_guard(env,mode,now,*,allow_build2=False):
    sign.guard(env)
    need(mode==MODE_DIAG or (allow_build2 is True and mode==MODE_UPLOAD and env.get("ASC_APPROVED_BUILD")=="2" and env.get("ASC_APPROVED_VERSION")=="0.1.0"))
    need(env.get("ASC_RUN_MODE")==mode and env.get("ASC_APPROVED_MODE")==mode)
    run=env.get("GITHUB_RUN_ID","")
    need(re.fullmatch("[1-9][0-9]*",run) and env.get("ASC_APPROVED_RUN_ID")==run)
    need(env.get("ASC_APPROVED_COMMIT")==env["GITHUB_SHA"])
    need(re.fullmatch("[0-9a-f]{64}",env.get("ASC_RUN_APPROVAL_SHA256","")))
    # The owner environment reviewer is the real approval boundary. These
    # nonsecret pins are the PM/owner's independent one-run scope record.
    need(env.get("ASC_EXCLUSIVE_OPERATION_REVIEWED")=="true" and env.get("ASC_NO_REPIN_OR_RESEND")=="true")
    start=env.get("ASC_APPROVED_AT","");end=env.get("ASC_APPROVED_UNTIL","")
    need(re.fullmatch("[1-9][0-9]*",start) and re.fullmatch("[1-9][0-9]*",end))
    start,end=int(start),int(end)
    need(type(now) is int and 0<=now-start<end-start<=RUN_SECONDS)
    info=sign.read(sign.ROOT/"CaptureTest/Info.plist")
    need(env.get("ASC_APPROVED_VERSION")==info["CFBundleShortVersionString"] and env.get("ASC_APPROVED_BUILD")==info["CFBundleVersion"])
    return end

def load_binding(secret,env,mode,now,*,allow_build2=False):
    deadline=run_guard(env,mode,now,allow_build2=allow_build2)
    c=json.loads(blob(secret),object_pairs_hook=unique)
    fields={"schema","role","scope","key_id","issuer","public_key_sha256","key_b64","binding_reviewed_at","binding_review_until","static_approval_sha256","target"}
    need(type(c) is dict and set(c)==fields and c["schema"]=="asc-persistent-v1")
    need(c["role"]=="Developer" and c["scope"]=="team-wide-approved-repository-target-only")
    need(type(c["key_id"]) is str and KEY.fullmatch(c["key_id"]) and type(c["issuer"]) is str and ISSUER.fullmatch(c["issuer"]))
    for k in ("public_key_sha256","static_approval_sha256"):need(type(c[k]) is str and re.fullmatch("[0-9a-f]{64}",c[k]))
    start,end=c["binding_reviewed_at"],c["binding_review_until"]
    need(type(start) is int and type(end) is int and 0<=now-start<end-start<=REVIEW_SECONDS and deadline<=end)
    target=c["target"]
    need(type(target) is dict and set(target)=={"repository_id","app_id","bundle","group_id","owner_tester_id","first_release_only"})
    need(target["repository_id"]==env["GITHUB_REPOSITORY_ID"]==env["APPROVED_REPOSITORY_ID"])
    need(type(target["repository_id"]) is str and re.fullmatch("[1-9][0-9]*",target["repository_id"]))
    need(all(valid_id(target[k]) for k in ("app_id","group_id","owner_tester_id")) and type(target["bundle"]) is str and re.fullmatch(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+",target["bundle"]))
    # This reviewed adapter only supports a first build with no previous
    # build/upload. Subsequent version-aware policy is a separate QA task.
    need(target["first_release_only"] is True)
    key=blob(c["key_b64"]);load_key(key,c["public_key_sha256"])
    expected={k:target[k] for k in ("app_id","bundle","group_id","owner_tester_id")}
    expected.update(version=env["ASC_APPROVED_VERSION"],build=env["ASC_APPROVED_BUILD"],commit=env["GITHUB_SHA"],run_id=env["GITHUB_RUN_ID"])
    grant=tuple((k,expected[k]) for k in TARGET)+tuple((k,c[k]) for k in ("key_id","issuer","public_key_sha256"))+(("approval_ref",env["ASC_RUN_APPROVAL_SHA256"]),("_credential_mode","persistent"),("_review_until",end),("_expires_at",deadline))
    return expected,grant,key

def make_persistent_gate(*args,**kwargs):
    # No durable cross-run consumed ledger is configured. Reject before any
    # key parsing, network access, signing or Xcode invocation.
    need(False)

def diagnostic_only(env,secret,now=lambda:int(time.time()),transport=https_get,diag=None):
    expected,fields,key=load_binding(secret,env,MODE_DIAG,now())
    from asc_diagnostic import DiagnosticASC
    api=DiagnosticASC(fields,load_key(key,dict(fields)["public_key_sha256"]),now,transport,diag)
    alternate=api.diagnose()
    # No signing runner, archive, P12 parsing, reservation or Xcode export.
    print("ASC_READ_ONLY_RELATIONSHIP_DIAGNOSTIC_PASS_NO_UPLOAD" if alternate else "ASC_READ_ONLY_PREFLIGHT_PASS_NO_UPLOAD",flush=True)
    return 0
