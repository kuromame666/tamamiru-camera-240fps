"""Isolated first-new-build contract. No production CLI, workflow or provider.
The prior build remains consumed even when its Apple upload history is unknown.
"""
import hashlib,json,re,time,os,pathlib,plistlib,tempfile
import owner_signing as sign
from upload_policy_model import need,Reject,exact
from team_adapter import TARGET,load_key,ORIGIN
from asc_diagnostic import DiagnosticASC,ReadFailure
from archive_gate import fingerprint
from operational import OperationalGate
from direct_upload import issue_operational,revoke,decode_token

VERSION="0.1.0"; BUILD="2"
REF1="refs/tags/camera-consumed-v0.1.0-b1"
REF2="refs/tags/camera-consumed-v0.1.0-b2"
PATTERN="refs/tags/camera-consumed-*"
HEX40=re.compile("[0-9a-f]{40}");HEX64=re.compile("[0-9a-f]{64}")
# Hash binds owner UI observation and specific new-number approval to exactly
# the app, group, tester, run and reviewed source, never raw identity in logs.
def digest(o):
    return hashlib.sha256(json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")).hexdigest()
def owner_review(expected,record,pins,now):
    need(type(record) is dict and set(record)==set(TARGET)|{"observed_at","ui_group_evidence_sha256","new_number_approval_sha256","only_internal_group","manual_assignment","no_external_or_auto","no_prior_build2_send","old_build1_never_retry","operator_exclusive"})
    need(all(record[k]==expected[k] for k in TARGET))
    need(expected["version"]==VERSION and expected["build"]==BUILD)
    need(type(now) is int and type(record["observed_at"]) is int and 0<=now-record["observed_at"]<=1200)
    for k in ("ui_group_evidence_sha256","new_number_approval_sha256"):need(type(record[k]) is str and HEX64.fullmatch(record[k]))
    for k in ("only_internal_group","manual_assignment","no_external_or_auto","no_prior_build2_send","old_build1_never_retry","operator_exclusive"):need(record[k] is True)
    need(type(pins) is dict and set(pins)=={"owner_review_sha256","review_expires_at","run_id","commit","repository_id","old_seed_commit","ruleset_id","governance_evidence_sha256"})
    for k in ("owner_review_sha256","governance_evidence_sha256"):need(type(pins[k]) is str and HEX64.fullmatch(pins[k]))
    need(pins["owner_review_sha256"]==digest(record))
    need(type(pins["review_expires_at"]) is int and record["observed_at"]<=now<pins["review_expires_at"]<=record["observed_at"]+1200)
    need(pins["run_id"]==expected["run_id"] and pins["commit"]==expected["commit"])
    need(type(pins["repository_id"]) is str and re.fullmatch("[1-9][0-9]*",pins["repository_id"]))
    need(type(pins["old_seed_commit"]) is str and HEX40.fullmatch(pins["old_seed_commit"]))
    need(type(pins["ruleset_id"]) is int and pins["ruleset_id"]>0)
    return True

class Build2ASC(DiagnosticASC):
    """Only observed exact double-403 may be complemented by owner review;
    it remains UNKNOWN, not an empty upload list. Never suppress contradictions."""
    def initial_build2(self,expected,record,pins):
        owner_review(expected,record,pins,self.now())
        a=self.g["app_id"];g=self.g["group_id"];t=self.g["owner_tester_id"];p=self.app_path
        need(all(self.g[k]==expected[k] for k in TARGET))
        self.mark("ASC_APP");obj=self._fetch(ORIGIN+p,p)
        need(type(obj) is dict and "errors" not in obj and obj["data"]["type"]=="apps" and obj["data"]["id"]==a and obj["data"]["attributes"]["bundleId"]==self.g["bundle"])
        self.mark("ASC_BUILDS");need(self.all(p+"/builds","builds")==[])
        self.mark("ASC_UPLOADS")
        history="DIRECT_EMPTY"
        try:need(self.all(p+"/buildUploads","buildUploads")==[])
        except ReadFailure as e:
            need(e.status==403 and self.direct_requests==1 and e.category in {"FORBIDDEN","UNKNOWN"})
            self.mark("ASC_UPLOAD_LINKAGES")
            try:
                need(self.all(self.linkages,"buildUploads")==[])
                history="RELATIONSHIP_EMPTY"
            except ReadFailure as er:
                need(er.status==403 and er.category in {"FORBIDDEN","UNKNOWN"})
                # _fetch tracks visited URLs; the first relationship request
                # must have been denied, not a partial paging result.
                need(sum(u.split("?")[0]==ORIGIN+self.linkages for u in self.issued)==1)
                history="UNKNOWN_DUAL_403_OWNER_NEW_NUMBER"
        self.mark("ASC_GROUPS");groups=self.all(p+"/betaGroups","betaGroups")
        need(len(groups)==1 and groups[0]["id"]==g)
        self.mark("ASC_GROUP_ATTRS")
        attrs=groups[0]["attributes"];need(type(attrs) is dict)
        expected_attrs={"isInternalGroup":True,"hasAccessToAllBuilds":False,"publicLinkEnabled":False}
        # Missing/null values may be explained by independent UI observation.
        # An explicitly contrary value or non-bool, even 0/1, always rejects.
        for k,v in expected_attrs.items():need(attrs.get(k) is None or attrs[k] is v)
        group_source="API_EXACT" if all(attrs.get(k) is v for k,v in expected_attrs.items()) else "OWNER_UI_COMPLEMENT"
        self.mark("ASC_APP_TESTERS");need([r["id"] for r in self.all("/v1/betaTesters","betaTesters")]==[t])
        self.mark("ASC_GROUP_TESTERS");need([r["id"] for r in self.all("/v1/betaGroups/"+g+"/betaTesters","betaTesters")]==[t])
        self.mark("ASC_PREFLIGHT_FRESHNESS")
        now=self.now();need(0<=now-self.start<=60 and now<self.g["_expires_at"])
        owner_review(expected,record,pins,now)
        return {"history":history,"group_source":group_source,"observed_at":now}

def _ref(payload,ref,commit):
    need(type(payload) is dict and payload.get("ref")==ref)
    obj=payload.get("object");need(type(obj) is dict and obj.get("type")=="commit" and obj.get("sha")==commit)
def _policy(policy,pins):
    need(type(policy) is dict and policy.get("id")==pins["ruleset_id"] and policy.get("target")=="tag" and policy.get("source_type")=="Repository" and policy.get("enforcement")=="active" and policy.get("bypass_actors")==[])
    need(policy.get("conditions")=={"ref_name":{"include":[PATTERN],"exclude":[]}})
    rules=policy.get("rules");need(type(rules) is list and all(type(r) is dict for r in rules) and sorted(r.get("type") for r in rules)==["deletion","update"])
def reserve(expected,record,pins,now,backend):
    """Protocol proof; backend adapter and live rule verification not implemented."""
    owner_review(expected,record,pins,now())
    need(backend.repository_id()==pins["repository_id"])
    _policy(backend.read_policy(pins["ruleset_id"]),pins)
    status,seed=backend.read_ref(REF1);need(status==200);_ref(seed,REF1,pins["old_seed_commit"])
    # NEW 201 only. GET-existing, even exact SHA, is never authority.
    status,created=backend.create_ref(REF2,expected["commit"]);need(status==201);_ref(created,REF2,expected["commit"])
    status,confirmed=backend.read_ref(REF2);need(status==200);_ref(confirmed,REF2,expected["commit"])
    _policy(backend.read_policy(pins["ruleset_id"]),pins)
    owner_review(expected,record,pins,now())
    return {"ref":REF2,"commit":expected["commit"],"run_id":expected["run_id"],"attempt":1,"reservation":"NEW_REF_CONFIRMED"}

class Build2Gate(OperationalGate):
    """Same native sign hooks, isolated only. The injected reservation and
    runner are test doubles, NOT a production provider implementation.
    """
    def __init__(self,expected,fields,key,env,now,transport,runner,record,pins,backend,diag=None,claim_fn=None):
        super().__init__(expected,fields,key,env,now,transport,runner,diag)
        self.record=dict(record);self.pins=dict(pins);self.backend=backend;self.claim=None;self.claim_fn=claim_fn
        sign.guard(env)
        need(env.get("GITHUB_REPOSITORY_ID")==pins["repository_id"])
        need(dict(fields).get("_credential_mode")=="persistent")
        need(all(dict(fields)[k]==expected[k] for k in TARGET))
        owner_review(expected,self.record,self.pins,now())
    def fresh(self):
        key=load_key(self.key,dict(self.fields)["public_key_sha256"])
        api=Build2ASC(self.fields,key,self.now,self.transport,self.diag)
        return api.initial_build2(self.expected,self.record,self.pins)
    def preflight(self):
        need(self.phase=="initial");self.fresh()
    def verified(self,path,options,ipa,contract):
        need(self.phase=="exported" and path==self.archive and fingerprint(path)==self.digest)
        need(contract==self.contract and ipa.is_file() and not ipa.is_symlink())
        expected=dict(self.expected,archive_sha256=self.digest)
        opts=plistlib.loads(options.read_bytes());exact(opts,expected)
        # Existing native archive/local IPA proof issuance is preserved.
        proof=dict(native_archive_metadata_verified=True,native_archive_signature_verified=True,local_ipa_verified=True,same_archive_verified=True,source_run_verified=True,manual_help_verified=True,owner_grant_verified=True)
        proposal=issue_operational(expected,opts,self.fields,proof);self.token=proposal["release_token"]
        frozen,_=decode_token(self.token);need(frozen==expected)
        e=dict(self.env);need(e["GITHUB_RUN_ID"]==expected["run_id"] and e["GITHUB_RUN_ATTEMPT"]=="1" and e["GITHUB_SHA"]==expected["commit"])
        fresh=self.fresh()
        need(self.now()-fresh["observed_at"]<=60 and fingerprint(path)==self.digest)
        self.claim=(reserve(expected,self.record,self.pins,self.now,self.backend) if self.claim_fn is None else self.claim_fn(expected,self.record,self.pins,self.now))
        # Test doubles model exact separate GH reserve job result. Real workflow
        # absent: production uploader remains disabled until governance verified.
        need(self.claim=={"ref":REF2,"commit":expected["commit"],"run_id":expected["run_id"],"attempt":1,"reservation":"NEW_REF_CONFIRMED"})
        need(self.now()-fresh["observed_at"]<=60 and fingerprint(path)==self.digest)
        owner_review(expected,self.record,self.pins,self.now())
        f=dict(self.fields);need(self.now()<f["_expires_at"])
        with tempfile.TemporaryDirectory(prefix="camera-build2-") as td:
            root=pathlib.Path(td);keyfile=root/"key.p8";optfile=root/"UploadOptions.plist"
            def private_put(p,b):
                fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,"wb") as out:out.write(b)
            private_put(keyfile,self.key);private_put(optfile,plistlib.dumps(proposal["options"]))
            need(fingerprint(path)==self.digest and self.now()<f["_expires_at"])
            owner_review(expected,self.record,self.pins,self.now());need(self.now()-fresh["observed_at"]<=60)
            argv=["xcodebuild","-exportArchive","-archivePath",str(path),"-exportPath",str(root/"export"),"-exportOptionsPlist",str(optfile),"-authenticationKeyPath",str(keyfile),"-authenticationKeyID",f["key_id"],"-authenticationKeyIssuerID",f["issuer"]]
            self.phase="consumed"
            if self.diag:self.diag.set_upload_boundary("RESERVED");self.diag.set_upload_boundary("CALL_BOUNDARY_ENTERED")
            try:r=self.runner.run_upload(argv)
            except BaseException:r="XCODE_REJECTED_OR_UNKNOWN"
            if self.diag:self.diag.set_upload_boundary("CALL_RETURNED")
            self.result=r if r in {"XCODE_RETURNED_SUCCESS","XCODE_EXIT_FAILURE","XCODE_REJECTED_OR_UNKNOWN"} else "XCODE_REJECTED_OR_UNKNOWN"
            self.phase="attempted"
        self.post_count=None
        try:
            # Do not query the two known denied upload-history routes again.
            # A build count alone cannot establish exact delivery or audience.
            api=Build2ASC(self.fields,load_key(self.key,f["public_key_sha256"]),self.now,self.transport,self.diag)
            api.mark("ASC_BUILDS")
            rows=api.all(api.app_path+"/builds","builds")
            self.post_count=len(rows)
        except BaseException:pass
        # Retain outcome only; do not claim Apple received, no resend.
    def emit(self):
        need(self.phase=="complete" and self.result is not None)
        print(self.result);print("APPLE_POST_BUILD_COUNT_UNKNOWN" if self.post_count is None else "APPLE_POST_BUILD_COUNT_"+("ZERO" if self.post_count==0 else "NONZERO"));print("APPLE_RECEIPT_UI_REQUIRED_NO_RETRY")
        return 2
