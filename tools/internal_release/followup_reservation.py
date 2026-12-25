"""Narrow build3 immutable admission and reservation; old build1/2 routines unchanged."""
import hashlib,json,os,pathlib,re,time,urllib.request,urllib.error
import owner_signing as sign
from github_reservation import GitHub,REF1,REF2,PROBE,policy_probe,_ref,get,seed_binding,HEX40,HEX64
from upload_policy_model import need
VERSION="0.1.0";BUILD="3";REF3="refs/tags/camera-consumed-v0.1.0-b3"
PATH3="/git/ref/tags/camera-consumed-v0.1.0-b3"
def digest(obj):return hashlib.sha256(json.dumps(obj,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")).hexdigest()
def product_digest(root=sign.ROOT):
    # Exact SDK-built product inputs, not workflow/release tooling.
    rows=[]
    for p in sorted((root/"CaptureTest").rglob("*"))+sorted((root/"TamamiruCaptureTest.xcodeproj").rglob("*")):
        need(not p.is_symlink())
        if p.is_file():
            rows.append((p.relative_to(root).as_posix(),hashlib.sha256(p.read_bytes()).hexdigest()))
    need(bool(rows));return digest(rows)
class FollowupGitHub(GitHub):
    def __init__(self,repo,token,*,write=False):
        super().__init__(repo,token,purpose="read");need(type(write) is bool);self.followup_write=write
    def read_ref(self,ref):
        need(ref in (REF1,REF2,REF3,PROBE))
        return self._followup("GET",PATH3) if ref==REF3 else super().read_ref(ref)
    def create_ref(self,ref,commit):
        need(self.followup_write is True and ref==REF3 and type(commit) is str and HEX40.fullmatch(commit))
        return self._followup("POST","/git/refs",{"ref":REF3,"sha":commit})
    def _followup(self,method,path,body=None):
        if method=="GET":need(path==PATH3 and body is None)
        else:need(method=="POST" and self.followup_write is True and path=="/git/refs" and type(body) is dict and set(body)=={"ref","sha"} and body["ref"]==REF3 and HEX40.fullmatch(body["sha"]))
        req=urllib.request.Request(self.base+path,method=method,data=None if body is None else json.dumps(body,separators=(",",":")).encode("ascii"),headers={"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28","Authorization":"Bearer "+self.token,"Content-Type":"application/json"})
        try:
            with self.opener.open(req,timeout=10) as res:
                need(res.geturl()==self.base+path);raw=res.read(1048577);need(len(raw)<=1048576)
                def unique(pairs):
                    out={}
                    for k,v in pairs:need(k not in out);out[k]=v
                    return out
                value=json.loads(raw,object_pairs_hook=unique) if raw else {};status=res.status
        except urllib.error.HTTPError as err:
            status=err.code;err.close();value={}
        need(type(status) is int and 100<=status<=599)
        print("FOLLOWUP_REF3_HTTP "+method+" "+str(status),flush=True)
        return status,value
def preguard(env,root=sign.ROOT):
    sign.guard(env)
    info=sign.read(root/"CaptureTest/Info.plist")
    need(info["CFBundleShortVersionString"]==VERSION and info["CFBundleVersion"]==BUILD)
    need(env.get("FOLLOWUP_BUILD3_ENABLED")=="true")
    need(env.get("RESERVATION_BUILD2_ENABLED")=="false" and env.get("RESERVATION_PROBE_ENABLED")=="false")
    need(get(env,"FOLLOWUP_BUILD3_COMMIT","[0-9a-f]{40}")==env["GITHUB_SHA"])
    for k in ("FOLLOWUP_BUILD3_APPROVAL_SHA256","FOLLOWUP_SDK_EVIDENCE_SHA256","FOLLOWUP_SDK_PRODUCT_SHA256"):get(env,k,"[0-9a-f]{64}")
    need(product_digest(root)==env["FOLLOWUP_SDK_PRODUCT_SHA256"])
    get(env,"FOLLOWUP_SDK_RUN_ID","[1-9][0-9]*");get(env,"FOLLOWUP_SDK_COMMIT","[0-9a-f]{40}")
def shared(env,backend):
    preguard(env)
    print("FOLLOWUP_STAGE REPOSITORY_RULESET",flush=True)
    need(backend.repository_id()==env["GITHUB_REPOSITORY_ID"])
    rule=int(get(env,"RESERVATION_RULESET_ID","[1-9][0-9]*"));ui=get(env,"RESERVATION_POLICY_UI_SHA256","[0-9a-f]{64}")
    probe=get(env,"RESERVATION_PROBE_COMMIT","[0-9a-f]{40}")
    get(env,"RESERVATION_PROBE_EVIDENCE_SHA256","[0-9a-f]{64}");need(env.get("RESERVATION_PROBE_VERIFIED")=="true")
    policy_probe(backend.read_policy(rule),rule,ui)
    status,obj=backend.read_ref(PROBE);need(status==200);_ref(obj,PROBE,probe)
    seed=get(env,"RESERVATION_OLD_SEED_COMMIT","[0-9a-f]{40}")
    hist=get(env,"RESERVATION_OLD_SEED_HISTORICAL_COMMIT","[0-9a-f]{40}")
    get(env,"RESERVATION_BUILD2_APPROVAL_SHA256","[0-9a-f]{64}")
    need(get(env,"RESERVATION_OLD_SEED_BINDING_SHA256","[0-9a-f]{64}")==seed_binding(env,seed,hist))
    # Existing old2 consumed tag must point to the same previously reviewed main as old1.
    need(get(env,"RESERVATION_BUILD2_COMMIT","[0-9a-f]{40}")==seed)
    for sha in (hist,seed,env["GITHUB_SHA"],env["FOLLOWUP_SDK_COMMIT"]):
        status,obj=backend.read_commit(sha);need(status==200 and type(obj) is dict and obj.get("sha")==sha)
    print("FOLLOWUP_STAGE OLD1_OLD2_REQUIRE_EXISTING",flush=True)
    for ref in (REF1,REF2):
        status,obj=backend.read_ref(ref);need(status==200);_ref(obj,ref,seed)
    return rule,ui,seed
def check(env,backend,*,unreserved):
    rule,ui,seed=shared(env,backend)
    status,obj=backend.read_ref(REF3)
    if unreserved:need(status==404)
    else:need(status==200);_ref(obj,REF3,env["GITHUB_SHA"])
    policy_probe(backend.read_policy(rule),rule,ui)
    return rule,ui,seed
def preflight_proof(env,now):
    # The trusted same-run Linux job emitted these only after real GET success.
    # No raw ASC IDs or credentials travel between jobs.
    need(env.get("ASC_PREFLIGHT_STATE")=="OLD2_INTERNAL_TARGET3_ABSENT")
    need(env.get("ASC_PREFLIGHT_COMMIT")==env.get("GITHUB_SHA") and env.get("ASC_PREFLIGHT_RUN")==env.get("GITHUB_RUN_ID"))
    need(env.get("ASC_PREFLIGHT_ATTEMPT")=="1" and env.get("GITHUB_RUN_ATTEMPT")=="1")
    observed=int(get(env,"ASC_PREFLIGHT_AT","[1-9][0-9]*"))
    get(env,"ASC_PREFLIGHT_CONTRACT_SHA256","[0-9a-f]{64}")
    until=int(get(env,"ASC_PREFLIGHT_UNTIL","[1-9][0-9]*"))
    need(type(now) is int and 0<=now-observed<1200 and observed<=now<until<=observed+1200)
    return observed
def reserve(env,backend,now=lambda:int(time.time())):
    observed=preflight_proof(env,now())
    rule,ui,_=check(env,backend,unreserved=True)
    commit=env["GITHUB_SHA"];run=get(env,"GITHUB_RUN_ID","[1-9][0-9]*")
    preflight_proof(env,now())
    status,obj=backend.create_ref(REF3,commit);need(status==201);_ref(obj,REF3,commit)
    status,obj=backend.read_ref(REF3);need(status==200);_ref(obj,REF3,commit)
    policy_probe(backend.read_policy(rule),rule,ui)
    return dict(ref=REF3,commit=commit,run_id=run,attempt=1,reservation="NEW_REF_CONFIRMED")
def receipt(env):
    need(env.get("RESERVATION_RECEIPT_STATE")=="NEW_REF_CONFIRMED")
    need(env.get("RESERVATION_RECEIPT_REF")==REF3 and env.get("RESERVATION_RECEIPT_COMMIT")==env.get("GITHUB_SHA"))
    need(env.get("RESERVATION_RECEIPT_RUN")==env.get("GITHUB_RUN_ID") and env.get("RESERVATION_RECEIPT_ATTEMPT")=="1")
    return dict(ref=REF3,commit=env["GITHUB_SHA"],run_id=env["GITHUB_RUN_ID"],attempt=1,reservation="NEW_REF_CONFIRMED")
