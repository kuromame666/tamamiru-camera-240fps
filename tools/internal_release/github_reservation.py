"""Narrow GitHub REST adapter: no Apple access; public ref metadata only."""
import json,os,re,ssl,urllib.error,urllib.parse,urllib.request,hashlib
from upload_policy_model import need
REF1="refs/tags/camera-consumed-v0.1.0-b1"
REF2="refs/tags/camera-consumed-v0.1.0-b2"
PATTERN="refs/tags/camera-consumed-*"
HEX40=re.compile("[0-9a-f]{40}");HEX64=re.compile("[0-9a-f]{64}")
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise ValueError("redirect rejected")
def _ref(payload,ref,commit):
    need(type(payload) is dict and payload.get("ref")==ref)
    obj=payload.get("object");need(type(obj) is dict and obj.get("type")=="commit" and obj.get("sha")==commit)

PROBE="refs/tags/camera-consumed-probe-v0.0.0-b0"
def api_path(ref):
    need(ref in {REF1,REF2,PROBE})
    return "/git/ref/"+ref[len("refs/"):]
def write_path(ref):
    need(ref==PROBE)
    return "/git/refs/"+ref[len("refs/"):]
class GitHub:
    def __init__(self,repo,token,*,purpose="probe",observe=None):
        need(purpose in {"probe","reservation","read"});self.purpose=purpose;self.observe=observe
        need(type(repo) is str and re.fullmatch("[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",repo))
        need(type(token) is str and 0<len(token)<=4096 and "\n" not in token and "\r" not in token)
        self.base="https://api.github.com/repos/"+repo;self.token=token
        self.opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    def call(self,method,path,body=None):
        need(method in {"GET","POST","PATCH","DELETE"})
        need(path=="" or re.fullmatch("/rulesets/[1-9][0-9]*",path) or re.fullmatch("/git/commits/[0-9a-f]{40}",path) or path=="/git/refs" or path in {api_path(r) for r in (REF1,REF2,PROBE)} or path==write_path(PROBE))
        if method=="POST":need(path=="/git/refs" and type(body) is dict and set(body)=={"ref","sha"} and body["ref"] in ({"refs/tags/camera-consumed-v0.1.0-b1",REF2} if self.purpose=="reservation" else {PROBE} if self.purpose=="probe" else set()) and HEX40.fullmatch(body["sha"]))
        elif method=="PATCH":need(self.purpose=="probe" and path==write_path(PROBE) and set(body)=={"sha","force"} and HEX40.fullmatch(body["sha"]) and body["force"] is True)
        elif method=="DELETE":need(self.purpose=="probe" and path==write_path(PROBE) and body is None)
        else:need(body is None)
        req=urllib.request.Request(self.base+path,method=method,data=None if body is None else json.dumps(body,separators=(",",":")).encode("ascii"),headers={"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28","Authorization":"Bearer "+self.token,"Content-Type":"application/json"})
        try:
            with self.opener.open(req,timeout=10) as res:
                need(res.geturl()==self.base+path)
                raw=res.read(1048577);need(len(raw)<=1048576)
                def unique(pairs):
                    out={}
                    for k,v in pairs:need(k not in out);out[k]=v
                    return out
                obj=json.loads(raw,object_pairs_hook=unique) if raw else {}
                self.report_http(method,path,body,res.status,"OK")
                return res.status,obj
        except urllib.error.HTTPError as err:
            # Errors are deliberately not printed, parsed, or returned raw.
            status=err.code
            category="UNKNOWN"
            try:
                raw=err.read(65537)
                if type(raw) is bytes and len(raw)<=65536:
                    payload=json.loads(raw)
                    message=payload.get("message") if type(payload) is dict else None
                    # The known rule-violation category only, never raw message.
                    # A generic forbidden/validation failure is not proof.
                    if type(message) is str and (message.startswith("Repository rule violations found") or message.startswith("GH013: Repository rule violations found")):
                        category="REPOSITORY_RULE_VIOLATION"
            except (ValueError,AttributeError,OSError):pass
            finally:err.close()
            self.report_http(method,path,body,status,category)
            return status,{"category":category}
    def report_http(self,method,path,body,status,category):
        if self.observe is None:return
        labels={"":"REPOSITORY",api_path(REF1):"REF1",api_path(REF2):"REF2",api_path(PROBE):"PROBE_REF",write_path(PROBE):"PROBE_REF"}
        label=labels.get(path)
        if path.startswith("/rulesets/"):label="RULESET"
        elif path.startswith("/git/commits/"):label="COMMIT"
        elif path=="/git/refs":
            label={REF1:"REF1",REF2:"REF2",PROBE:"PROBE_REF"}.get(body.get("ref"))
        need(label in {"REPOSITORY","RULESET","COMMIT","REF1","REF2","PROBE_REF"} and type(status) is int and 100<=status<=599 and category in {"OK","UNKNOWN","REPOSITORY_RULE_VIOLATION"})
        self.observe(method,label,status,category)
    def repository_id(self):
        status,obj=self.call("GET","");need(status==200 and type(obj["id"]) is int);return str(obj["id"])
    def read_policy(self,rule):
        need(type(rule) is int and rule>0)
        status,obj=self.call("GET","/rulesets/"+str(rule));need(status==200)
        return obj
    def read_commit(self,sha):
        need(type(sha) is str and HEX40.fullmatch(sha))
        return self.call("GET","/git/commits/"+sha)
    def read_ref(self,ref):return self.call("GET",api_path(ref))
    def create_ref(self,ref,commit):return self.call("POST","/git/refs",dict(ref=ref,sha=commit))
    def probe_update(self,commit):
        return self.call("PATCH",write_path(PROBE),dict(sha=commit,force=True))
    def probe_delete(self):return self.call("DELETE",write_path(PROBE))

def policy_probe(policy,rule,ui_digest):
    # Lower-privilege token may omit bypass list. Only independent, separately
    # pinned owner governance evidence can cover omission, never a nonempty list.
    need(type(ui_digest) is str and HEX64.fullmatch(ui_digest))
    need(type(policy) is dict and policy.get("id")==rule and policy.get("target")=="tag" and policy.get("source_type")=="Repository" and policy.get("enforcement")=="active")
    need("bypass_actors" not in policy or policy["bypass_actors"]==[])
    need(policy.get("conditions")=={"ref_name":{"include":[PATTERN],"exclude":[]}})
    rs=policy.get("rules");need(type(rs) is list and all(type(r) is dict for r in rs) and sorted(r.get("type") for r in rs)==["deletion","update"])
    return "BYPASS_API_EXACT" if "bypass_actors" in policy else "BYPASS_UI_PIN_REQUIRED"
def proof_probe(backend,repo_id,rule,ui_digest,commit,other):
    need(type(rule) is int and rule>0 and HEX40.fullmatch(commit) and HEX40.fullmatch(other) and commit!=other)
    need(backend.repository_id()==repo_id)
    mode=policy_probe(backend.read_policy(rule),rule,ui_digest)
    for sha in (commit,other):
        status,obj=backend.read_commit(sha);need(status==200 and type(obj) is dict and obj.get("sha")==sha)
    status,obj=backend.create_ref(PROBE,commit);need(status==201);_ref(obj,PROBE,commit)
    status,obj=backend.read_ref(PROBE);need(status==200);_ref(obj,PROBE,commit)
    status,_=backend.create_ref(PROBE,commit);need(status in {409,422})
    # Both writes target only the dedicated probe ref. No cleanup allowed.
    status,err=backend.probe_update(other);need(status in {403,422} and err=={"category":"REPOSITORY_RULE_VIOLATION"})
    status,obj=backend.read_ref(PROBE);need(status==200);_ref(obj,PROBE,commit)
    status,err=backend.probe_delete();need(status in {403,422} and err=={"category":"REPOSITORY_RULE_VIOLATION"})
    status,obj=backend.read_ref(PROBE);need(status==200);_ref(obj,PROBE,commit)
    need(policy_probe(backend.read_policy(rule),rule,ui_digest)==mode)
    return mode

def get(env,k,pattern):
    v=env.get(k);need(type(v) is str and re.fullmatch(pattern,v));return v
def seed_binding(env,record_commit,historical_commit):
    need(record_commit!=historical_commit)
    o={"schema":"camera-build1-consumed-record-v1","repository_id":env["GITHUB_REPOSITORY_ID"],"version":"0.1.0","build":"1","historical_commit":historical_commit,"record_commit":record_commit,"approval_sha256":env["RESERVATION_BUILD2_APPROVAL_SHA256"]}
    return hashlib.sha256(json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")).hexdigest()
def shared(env,backend,*,require_seed=True,mark=lambda stage:None):
    mark("PINS")
    import owner_signing as sign
    sign.guard(env)
    need(env.get("RESERVATION_BUILD2_ENABLED")=="true")
    need(get(env,"RESERVATION_BUILD2_COMMIT","[0-9a-f]{40}")==env["GITHUB_SHA"])
    need(get(env,"RESERVATION_BUILD2_APPROVAL_SHA256","[0-9a-f]{64}"))
    rule=int(get(env,"RESERVATION_RULESET_ID","[1-9][0-9]*"))
    ui=get(env,"RESERVATION_POLICY_UI_SHA256","[0-9a-f]{64}")
    probe=get(env,"RESERVATION_PROBE_COMMIT","[0-9a-f]{40}")
    need(get(env,"RESERVATION_PROBE_EVIDENCE_SHA256","[0-9a-f]{64}"))
    need(env.get("RESERVATION_PROBE_VERIFIED")=="true")
    mark("REPOSITORY");need(backend.repository_id()==env["GITHUB_REPOSITORY_ID"])
    mark("RULESET");policy_probe(backend.read_policy(rule),rule,ui)
    mark("PROBE_REF");status,obj=backend.read_ref(PROBE);need(status==200);_ref(obj,PROBE,probe)
    seed=get(env,"RESERVATION_OLD_SEED_COMMIT","[0-9a-f]{40}")
    historical=get(env,"RESERVATION_OLD_SEED_HISTORICAL_COMMIT","[0-9a-f]{40}")
    binding=seed_binding(env,seed,historical)
    need(get(env,"RESERVATION_OLD_SEED_BINDING_SHA256","[0-9a-f]{64}")==binding)
    mark("HISTORICAL_COMMIT");status,obj=backend.read_commit(historical);need(status==200 and type(obj) is dict and obj.get("sha")==historical)
    if require_seed:
        mark("REF1_READ");status,obj=backend.read_ref(REF1);need(status==200);_ref(obj,REF1,seed)
    return rule,ui,seed

def actual_reserve(env,backend,mark=lambda stage:None):
    # Only a dedicated owner-dispatched, non-secret Linux job may call this.
    rule,ui,seed=shared(env,backend,require_seed=False,mark=mark)
    run=get(env,"GITHUB_RUN_ID","[1-9][0-9]*")
    import owner_signing as sign
    mark("SOURCE_VERSION");need(sign.read(sign.ROOT/"CaptureTest/Info.plist")["CFBundleVersion"]=="2")
    commit=env["GITHUB_SHA"]
    for stage,sha in (("OLD_COMMIT",seed),("NEW_COMMIT",commit)):
        mark(stage);status,obj=backend.read_commit(sha);need(status==200 and type(obj) is dict and obj.get("sha")==sha)
    # Old ambiguous build1 is permanently consumed, exact historical source pin.
    # A missing seed alone may be created; an existing exact seed is accepted.
    mark("REF1_READ");status,obj=backend.read_ref(REF1)
    if status==404:
        need(seed==commit) # New seed must reference the reviewed current main, not historical source.
        mark("REF1_CREATE");status,obj=backend.create_ref(REF1,seed);need(status==201);_ref(obj,REF1,seed)
        mark("REF1_READBACK");status,obj=backend.read_ref(REF1);need(status==200);_ref(obj,REF1,seed)
    else:
        need(status==200);_ref(obj,REF1,seed)
    mark("PRE_REF2_RULESET");policy_probe(backend.read_policy(rule),rule,ui)
    mark("REF2_CREATE");status,obj=backend.create_ref(REF2,commit);need(status==201);_ref(obj,REF2,commit)
    mark("REF2_READBACK");status,obj=backend.read_ref(REF2);need(status==200);_ref(obj,REF2,commit)
    mark("FINAL_RULESET");policy_probe(backend.read_policy(rule),rule,ui)
    return {"ref":REF2,"commit":commit,"run_id":run,"attempt":1,"reservation":"NEW_REF_CONFIRMED"}

class Stage:
    ALLOWED={"SOURCE_GUARD","PINS","REPOSITORY","RULESET","PROBE_REF","SOURCE_VERSION","HISTORICAL_COMMIT","OLD_COMMIT","NEW_COMMIT","REF1_READ","REF1_CREATE","REF1_READBACK","PRE_REF2_RULESET","REF2_READ","REF2_CREATE","REF2_READBACK","FINAL_RULESET","OUTPUT"}
    def __init__(self):self.stage="SOURCE_GUARD"
    def __call__(self,stage):
        need(stage in self.ALLOWED);self.stage=stage
        print("RESERVATION_STAGE "+stage,flush=True)
def http_marker(method,label,status,category):
    need(method in {"GET","POST","PATCH","DELETE"} and label in {"REPOSITORY","RULESET","COMMIT","REF1","REF2","PROBE_REF"} and type(status) is int and 100<=status<=599 and category in {"OK","UNKNOWN","REPOSITORY_RULE_VIOLATION"})
    print("RESERVATION_HTTP "+method+" "+label+" "+str(status)+" "+category,flush=True)
def diagnose_read_only(env,backend,mark=lambda stage:None,*,require_unreserved=True):
    # Same pins/policy and real REST paths as reservation; no write methods.
    rule,ui,seed=shared(env,backend,require_seed=False,mark=mark)
    mark("SOURCE_VERSION")
    import owner_signing as sign
    need(sign.read(sign.ROOT/"CaptureTest/Info.plist")["CFBundleVersion"]=="2")
    for stage,sha in (("OLD_COMMIT",seed),("NEW_COMMIT",env["GITHUB_SHA"])):
        mark(stage);status,obj=backend.read_commit(sha);need(status==200 and type(obj) is dict and obj.get("sha")==sha)
    for stage,ref,sha in (("REF1_READ",REF1,seed),("REF2_READ",REF2,env["GITHUB_SHA"])):
        mark(stage);status,obj=backend.read_ref(ref)
        if status==404:print("RESERVATION_READBACK "+stage+" ABSENT",flush=True)
        elif status==200:
            _ref(obj,ref,sha);print("RESERVATION_READBACK "+stage+" EXACT_PRESENT",flush=True)
            need(not (require_unreserved and ref==REF2))
        else:need(False)
    mark("FINAL_RULESET");policy_probe(backend.read_policy(rule),rule,ui)
    print("RESERVATION_READ_ONLY_PREFLIGHT_PASS_NO_WRITE",flush=True)
def diagnostic_main():
    import owner_signing as sign
    tok=os.environ.pop("GITHUB_TOKEN",None)
    mark=Stage();mark("SOURCE_GUARD")
    try:
        sign.source_gate()
        need(not any(os.environ.get(k) for k in sign.SECRET_KEYS+("ASC_RELEASE_CREDENTIAL_B64",)))
        need(os.environ.get("RESERVATION_DIAGNOSTIC_ONLY_APPROVED")=="true")
        diagnose_read_only(os.environ,GitHub(os.environ["GITHUB_REPOSITORY"],tok,purpose="read",observe=http_marker),mark=mark)
        return 0
    except BaseException:
        print("RESERVATION_READ_ONLY_PREFLIGHT_REJECTED stage="+mark.stage,flush=True);return 2
def reserve_main():
    import owner_signing as sign
    tok=os.environ.pop("GITHUB_TOKEN",None)
    mark=Stage();mark("SOURCE_GUARD")
    try:
        sign.source_gate()
        # No Apple or P12 material in this process.
        need(not any(os.environ.get(k) for k in sign.SECRET_KEYS+("ASC_RELEASE_CREDENTIAL_B64",)))
        r=actual_reserve(os.environ,GitHub(os.environ["GITHUB_REPOSITORY"],tok,purpose="reservation",observe=http_marker),mark=mark)
        # GitHub-owned output file, fixed keys and public values exclusively.
        mark("OUTPUT")
        with open(os.environ["GITHUB_OUTPUT"],"a",encoding="ascii") as out:
            for k,v in r.items():out.write(k+"="+str(v)+"\n")
        print("BUILD2_RESERVATION_NEW_REF_CONFIRMED_NO_UPLOAD",flush=True);return 0
    except BaseException:
        print("BUILD2_RESERVATION_REJECTED_NO_RETRY stage="+mark.stage,flush=True);return 2

def main():
    # Optional nonsecret probe entry only. No real reservation CLI/send.
    import owner_signing as sign
    token=os.environ.pop("GITHUB_TOKEN",None)
    try:
        need(len(__import__("sys").argv)==2 and __import__("sys").argv[1]=="probe")
        sign.source_gate()
        e=os.environ;need(e.get("RESERVATION_PROBE_ENABLED")=="true" and re.fullmatch("[1-9][0-9]*",e["GITHUB_RUN_ID"]))
        rule=e["RESERVATION_RULESET_ID"];need(re.fullmatch("[1-9][0-9]*",rule))
        need(e["RESERVATION_PROBE_COMMIT"]==e["GITHUB_SHA"])
        m=proof_probe(GitHub(e["GITHUB_REPOSITORY"],token),e["GITHUB_REPOSITORY_ID"],int(rule),e["RESERVATION_POLICY_UI_SHA256"],e["GITHUB_SHA"],e["RESERVATION_PROBE_OTHER_COMMIT"])
        print("RESERVATION_PROBE_CREATE_DUPLICATE_UPDATE_DELETE_PASS "+m,flush=True);return 0
    except BaseException:
        print("RESERVATION_PROBE_REJECTED_NO_RETRY",flush=True);return 2
if __name__=="__main__":raise SystemExit(main())
