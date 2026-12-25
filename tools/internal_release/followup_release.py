"""Exact 0.1.0(3) follow-up mode. Old first-release admission remains unchanged."""
import json,re,time,os,pathlib,plistlib,tempfile
import owner_signing as sign
from upload_policy_model import need,exact
from operational import OperationalGate,blob,unique
from team_adapter import TARGET,KEY,ISSUER,valid_id,load_key,ORIGIN,https_get,DirectXcodeRunner
from asc_diagnostic import DiagnosticASC,ReadFailure
from archive_gate import fingerprint
from direct_upload import issue_operational,decode_token
from followup_reservation import VERSION,BUILD,REF3,HEX40,HEX64,digest,preguard,receipt,check,get,preflight_proof
MODE="followup-internal-upload"
def guard(env,now,*,reserved=True):
    preguard(env)
    if reserved:receipt(env);preflight_proof(env,now)
    else:need(all(env.get(k) is None for k in ('RESERVATION_RECEIPT_STATE','RESERVATION_RECEIPT_REF','RESERVATION_RECEIPT_COMMIT','RESERVATION_RECEIPT_RUN','RESERVATION_RECEIPT_ATTEMPT')))
    need(env.get("ASC_RUN_MODE")==MODE==env.get("ASC_APPROVED_MODE"))
    run=get(env,"GITHUB_RUN_ID","[1-9][0-9]*");need(env.get("ASC_APPROVED_RUN_ID")==run)
    need(env.get("ASC_APPROVED_COMMIT")==env["GITHUB_SHA"] and env.get("ASC_APPROVED_VERSION")==VERSION and env.get("ASC_APPROVED_BUILD")==BUILD)
    for k in ("ASC_RUN_APPROVAL_SHA256","ASC_OWNER_UI_EVIDENCE_SHA256","ASC_OWNER_UI_CONTRACT_SHA256","FOLLOWUP_CREDENTIAL_BINDING_SHA256","FOLLOWUP_PRIOR_RECEIPT_SHA256","FOLLOWUP_STATIC_APPROVAL_SHA256"):
        get(env,k,"[0-9a-f]{64}")
    for k in ("ASC_EXCLUSIVE_OPERATION_REVIEWED","ASC_NO_REPIN_OR_RESEND","ASC_OWNER_UI_REVIEWED","ASC_NEW_NUMBER_EXCLUSIVE_APPROVED","FOLLOWUP_CREDENTIAL_REUSE_APPROVED"):
        need(env.get(k)=="true")
    need(env.get("FOLLOWUP_KNOWN_HISTORY_403_APPROVED") in {"true","false"})
    start=int(get(env,"ASC_APPROVED_AT","[1-9][0-9]*"));end=int(get(env,"ASC_APPROVED_UNTIL","[1-9][0-9]*"));obs=int(get(env,"ASC_OWNER_UI_OBSERVED_AT","[1-9][0-9]*"))
    need(type(now) is int and 0<=now-start<end-start<=1200 and 0<=now-obs<1200 and end<=obs+1200)
    if reserved:need(env['ASC_PREFLIGHT_CONTRACT_SHA256']==env['ASC_OWNER_UI_CONTRACT_SHA256'] and env['ASC_PREFLIGHT_UNTIL']==env['ASC_APPROVED_UNTIL'])
    return end
def credential_digest(c):
    # Nonsecret private evidence digest; no actual identity/key string is printed.
    return digest({k:c[k] for k in ("schema","role","scope","key_id","issuer","public_key_sha256","static_approval_sha256","target")})
def load_followup(secret,env,now,*,reserved=True):
    deadline=guard(env,now,reserved=reserved)
    c=json.loads(blob(secret),object_pairs_hook=unique)
    need(type(c) is dict and set(c)=={"schema","role","scope","key_id","issuer","public_key_sha256","key_b64","binding_reviewed_at","binding_review_until","static_approval_sha256","target"})
    need(c["schema"]=="asc-persistent-v1" and c["role"]=="Developer" and c["scope"]=="team-wide-approved-repository-target-only")
    need(type(c["key_id"]) is str and KEY.fullmatch(c["key_id"]) and type(c["issuer"]) is str and ISSUER.fullmatch(c["issuer"]))
    for k in ("public_key_sha256","static_approval_sha256"):need(type(c[k]) is str and HEX64.fullmatch(c[k]))
    need(c["static_approval_sha256"]==env["FOLLOWUP_STATIC_APPROVAL_SHA256"])
    start,end=c["binding_reviewed_at"],c["binding_review_until"]
    need(type(start) is int and type(end) is int and 0<=now-start<end-start<=90*86400 and deadline<=end)
    target=c["target"]
    need(type(target) is dict and set(target)=={"repository_id","app_id","bundle","group_id","owner_tester_id","first_release_only"})
    need(target["repository_id"]==env["GITHUB_REPOSITORY_ID"]==env["APPROVED_REPOSITORY_ID"])
    need(all(valid_id(target[k]) for k in ("app_id","group_id","owner_tester_id")) and type(target["bundle"]) is str and re.fullmatch(r"[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+",target["bundle"]))
    # Preserve the old first-release metadata unchanged. Its scope is NOT a
    # follow-up approval. Only distinct owner-reviewed exact key binding and
    # exact run/target/contract pins supplied for THIS follow-up may proceed.
    need(target["first_release_only"] is True and credential_digest(c)==env["FOLLOWUP_CREDENTIAL_BINDING_SHA256"])
    key=blob(c["key_b64"]);load_key(key,c["public_key_sha256"])
    expected={k:target[k] for k in ("app_id","bundle","group_id","owner_tester_id")}
    expected.update(version=VERSION,build=BUILD,commit=env["GITHUB_SHA"],run_id=env["GITHUB_RUN_ID"])
    grant=tuple((k,expected[k]) for k in TARGET)+tuple((k,c[k]) for k in ("key_id","issuer","public_key_sha256"))+(("approval_ref",env["ASC_RUN_APPROVAL_SHA256"]),("_credential_mode","persistent-followup"),("_review_until",end),("_expires_at",deadline))
    return expected,grant,key
def owner_record(expected,env):
    return dict({k:expected[k] for k in TARGET},
      schema="camera-followup-v1",observed_at=int(env["ASC_OWNER_UI_OBSERVED_AT"]),
      ui_group_evidence_sha256=env["ASC_OWNER_UI_EVIDENCE_SHA256"],new_number_approval_sha256=env["FOLLOWUP_BUILD3_APPROVAL_SHA256"],
      prior_receipt_sha256=env["FOLLOWUP_PRIOR_RECEIPT_SHA256"],credential_binding_sha256=env["FOLLOWUP_CREDENTIAL_BINDING_SHA256"],
      static_approval_sha256=env["FOLLOWUP_STATIC_APPROVAL_SHA256"],sdk_product_sha256=env["FOLLOWUP_SDK_PRODUCT_SHA256"],
      run_approval_sha256=env["ASC_RUN_APPROVAL_SHA256"],
      only_internal_group=True,manual_assignment=True,no_external_or_auto=True,old2_internal_received=True,
      no_prior_build3_send=True,old1_2_never_retry=True,operator_exclusive=True,credential_followup_reuse_approved=True,
      known_history_403_approved=env["FOLLOWUP_KNOWN_HISTORY_403_APPROVED"]=="true")
def owner_review(expected,record,env,now,*,reserved=True):
    guard(env,now,reserved=reserved)
    need(expected["version"]==VERSION and expected["build"]==BUILD and expected["commit"]==env["GITHUB_SHA"] and expected["run_id"]==env["GITHUB_RUN_ID"])
    need(record==owner_record(expected,env) and digest(record)==env["ASC_OWNER_UI_CONTRACT_SHA256"])
class Build3ASC(DiagnosticASC):
    def builds(self,*,post=False):
        self.mark("ASC_BUILDS")
        rows=self.all(self.app_path+"/builds","builds")
        need(1<=len(rows)<=(2 if post else 1))
        observed={}
        for row in rows:
            a=row["attributes"];need(type(a) is dict and a.get("version") in ({"2","3"} if post else {"2"}))
            number=a["version"];need(number not in observed and a.get("buildAudienceType")=="INTERNAL_ONLY" and a.get("expired") is False)
            if number=="2":need(a.get("processingState")=="VALID")
            else:need(a.get("processingState") in {"PROCESSING","VALID","FAILED","INVALID"})
            path="/v1/builds/"+row["id"]+"/preReleaseVersion";self.paths.add(path)
            obj=self._fetch(ORIGIN+path,path);need(type(obj) is dict and "errors" not in obj)
            item=obj["data"];need(type(item) is dict and item.get("type")=="preReleaseVersions" and valid_id(item.get("id")))
            attr=item["attributes"];need(type(attr) is dict and attr.get("version")==VERSION and attr.get("platform")=="IOS")
            relationship=row.get("relationships",{}).get("preReleaseVersion",{})
            if "data" in relationship:need(relationship["data"]=={"type":"preReleaseVersions","id":item["id"]})
            observed[number]=a["processingState"]
        need("2" in observed and (post or "3" not in observed))
        return observed
    def history(self,record):
        self.mark("ASC_UPLOADS")
        route="DIRECT";direct=self.app_path+"/buildUploads"
        try:rows=self.all(direct,"buildUploads")
        except ReadFailure as e:
            need(e.status==403 and self.direct_requests==1 and e.category in {"FORBIDDEN","UNKNOWN"})
            self.mark("ASC_UPLOAD_LINKAGES");route="RELATIONSHIP"
            try:rows=self.all(self.linkages,"buildUploads")
            except ReadFailure as er:
                need(er.status==403 and er.category in {"FORBIDDEN","UNKNOWN"} and sum(u.split("?")[0]==ORIGIN+self.linkages for u in self.issued)==1)
                need(record["known_history_403_approved"] is True)
                return "UNKNOWN_DUAL_403_EXPLICIT_FOLLOWUP"
        details=rows
        if route=="RELATIONSHIP":
            need(len(rows)<=20);details=[]
            for row in rows:
                self.mark("ASC_UPLOAD_DETAILS")
                path="/v1/buildUploads/"+row["id"];self.paths.add(path)
                obj=self._fetch(ORIGIN+path,path);need(type(obj) is dict and "errors" not in obj and obj["data"]["id"]==row["id"])
                details.append(obj["data"])
        for row in details:
            need(not self.verify_detail(row))
            a=row["attributes"];need(a["cfBundleShortVersionString"]==VERSION and a["cfBundleVersion"] in {"1","2"})
        return "DIRECT_TARGET_ABSENT" if route=="DIRECT" else "RELATIONSHIP_TARGET_ABSENT"
    def initial3(self,expected,record,env,*,reserved=True):
        owner_review(expected,record,env,self.now(),reserved=reserved)
        a=self.g["app_id"];g=self.g["group_id"];t=self.g["owner_tester_id"];p=self.app_path
        need(all(self.g[k]==expected[k] for k in TARGET))
        self.mark("ASC_APP");obj=self._fetch(ORIGIN+p,p)
        need(type(obj) is dict and "errors" not in obj and obj["data"]["type"]=="apps" and obj["data"]["id"]==a and obj["data"]["attributes"]["bundleId"]==self.g["bundle"])
        need(self.builds()=={"2":"VALID"})
        history=self.history(record)
        self.mark("ASC_GROUPS");groups=self.all(p+"/betaGroups","betaGroups")
        need(len(groups)==1 and groups[0]["id"]==g)
        self.mark("ASC_GROUP_ATTRS");attrs=groups[0]["attributes"];need(type(attrs) is dict)
        flags={"isInternalGroup":True,"hasAccessToAllBuilds":False,"publicLinkEnabled":False}
        for k,v in flags.items():need(attrs.get(k) is None or attrs[k] is v)
        group_source="API_EXACT" if all(attrs.get(k) is v for k,v in flags.items()) else "OWNER_UI_COMPLEMENT"
        self.mark("ASC_APP_TESTERS");need([r["id"] for r in self.all("/v1/betaTesters","betaTesters")]==[t])
        self.mark("ASC_GROUP_TESTERS");need([r["id"] for r in self.all("/v1/betaGroups/"+g+"/betaTesters","betaTesters")]==[t])
        self.mark("ASC_PREFLIGHT_FRESHNESS");now=self.now()
        need(0<=now-self.start<=60 and now<self.g["_expires_at"]);owner_review(expected,record,env,now,reserved=reserved)
        print("FOLLOWUP_ASC_OLD2_INTERNAL_TARGET3_ABSENT "+history+" "+group_source,flush=True)
        return {"history":history,"group_source":group_source,"observed_at":now}
def read_only_preflight(env,secret,backend,now=lambda:int(time.time()),transport=https_get,diag=None):
    expected,fields,key=load_followup(secret,env,now(),reserved=False)
    record=owner_record(expected,env);owner_review(expected,record,env,now(),reserved=False)
    check(env,backend,unreserved=True)
    fresh=Build3ASC(fields,load_key(key,dict(fields)["public_key_sha256"]),now,transport,diag).initial3(expected,record,env,reserved=False)
    check(env,backend,unreserved=True)
    owner_review(expected,record,env,now(),reserved=False)
    need(0<=now()-fresh["observed_at"]<=60)
    return dict(state="OLD2_INTERNAL_TARGET3_ABSENT",commit=env["GITHUB_SHA"],run_id=env["GITHUB_RUN_ID"],attempt="1",at=str(fresh["observed_at"]),until=env["ASC_APPROVED_UNTIL"],contract_sha256=env["ASC_OWNER_UI_CONTRACT_SHA256"])
class Build3Gate(OperationalGate):
    def __init__(self,expected,fields,key,env,now,transport,runner,record,backend,diag=None):
        super().__init__(expected,fields,key,env,now,transport,runner,diag)
        self.record=dict(record);self.backend=backend;self.claim=None
        self.used=False;owner_review(expected,self.record,self.env,now())
        need(dict(fields).get("_credential_mode")=="persistent-followup" and all(dict(fields)[k]==expected[k] for k in TARGET))
    def fresh(self):
        key=load_key(self.key,dict(self.fields)["public_key_sha256"])
        return Build3ASC(self.fields,key,self.now,self.transport,self.diag).initial3(self.expected,self.record,self.env)
    def preflight(self):
        need(self.phase=="initial");check(self.env,self.backend,unreserved=False);self.fresh()
    def claim_once(self,expected):
        need(not self.used and all(expected[k]==self.expected[k] for k in TARGET))
        self.used=True;owner_review(expected,self.record,self.env,self.now())
        check(self.env,self.backend,unreserved=False)
        return receipt(self.env)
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
        self.claim=self.claim_once(expected)
        # Exact new-only receipt from dedicated Linux reserve job; no retry.
        need(self.claim=={"ref":REF3,"commit":expected["commit"],"run_id":expected["run_id"],"attempt":1,"reservation":"NEW_REF_CONFIRMED"})
        need(self.now()-fresh["observed_at"]<=60 and fingerprint(path)==self.digest)
        owner_review(expected,self.record,self.env,self.now())
        f=dict(self.fields);need(self.now()<f["_expires_at"])
        with tempfile.TemporaryDirectory(prefix="camera-build3-") as td:
            root=pathlib.Path(td);keyfile=root/"key.p8";optfile=root/"UploadOptions.plist"
            def private_put(p,b):
                fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,"wb") as out:out.write(b)
            private_put(keyfile,self.key);private_put(optfile,plistlib.dumps(proposal["options"]))
            need(fingerprint(path)==self.digest and self.now()<f["_expires_at"])
            owner_review(expected,self.record,self.env,self.now());need(self.now()-fresh["observed_at"]<=60)
            argv=["xcodebuild","-exportArchive","-archivePath",str(path),"-exportPath",str(root/"export"),"-exportOptionsPlist",str(optfile),"-authenticationKeyPath",str(keyfile),"-authenticationKeyID",f["key_id"],"-authenticationKeyIssuerID",f["issuer"]]
            self.phase="consumed"
            if self.diag:self.diag.set_upload_boundary("RESERVED");self.diag.set_upload_boundary("CALL_BOUNDARY_ENTERED")
            try:r=self.runner.run_upload(argv)
            except BaseException:r="XCODE_REJECTED_OR_UNKNOWN"
            if self.diag:self.diag.set_upload_boundary("CALL_RETURNED")
            self.result=r if r in {"XCODE_RETURNED_SUCCESS","XCODE_EXIT_FAILURE","XCODE_REJECTED_OR_UNKNOWN"} else "XCODE_REJECTED_OR_UNKNOWN"
            self.phase="attempted"
        self.post_state="UNKNOWN"
        try:
            api=Build3ASC(self.fields,load_key(self.key,f["public_key_sha256"]),self.now,self.transport,self.diag)
            observed=api.builds(post=True)
            self.post_state="TARGET3_INTERNAL_PRESENT" if "3" in observed else "TARGET3_NOT_YET_OBSERVED"
        except BaseException:pass
    def emit(self):
        need(self.phase=="complete" and self.result is not None)
        print(self.result);print("APPLE_POST_"+self.post_state)
        print("APPLE_RECEIPT_UI_REQUIRED_NO_RETRY")
        # Apple processing/receipt UI remains separate even if immediate API
        # target exists; no upload success inferred from Xcode return alone.
        return 2
def make_gate(env,secret,q,backend,now=lambda:int(time.time()),transport=https_get,runner=None,diag=None):
    expected,fields,key=load_followup(secret,env,now())
    need(all(q[k]==expected[k] for k in ("bundle","version","build")))
    expected.update(team=q["team"],profile_uuid=q["profile_uuid"])
    record=owner_record(expected,env);owner_review(expected,record,env,now())
    import xcode_help_probe
    need(xcode_help_probe.run(require_manual=True)==0)
    gate=Build3Gate(expected,fields,key,env,now,transport,runner or DirectXcodeRunner(),record,backend,diag)
    gate.preflight();return gate
