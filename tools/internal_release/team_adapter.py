"""Isolated adapter for a one-use, explicitly approved Developer team key.
Entry only via separately protected explicit release mode.
"""
import base64,hashlib,json,re,time,urllib.parse,urllib.request,urllib.error,ssl
from dataclasses import dataclass
from upload_policy_model import need,Reject
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec,utils

ORIGIN="https://api.appstoreconnect.apple.com"
ID=re.compile(r"[A-Za-z0-9-]+")
KEY=re.compile(r"[A-Z0-9]{10}")
ISSUER=re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
TARGET=("app_id","bundle","group_id","owner_tester_id","version","build","commit","run_id")
EXCEPTION=TARGET+("key_id","issuer","public_key_sha256","approval_ref")
def base64url(b):return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")
def canonical(x):return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
def valid_id(x):return type(x) is str and ID.fullmatch(x) is not None
def grant(auth,expected,now,*,operator_review=False):
    need(type(auth) is dict and set(("kind","role","active","team_wide_scope","explicit_one_use_exception","scope_readback_complete","identity_verified","no_certificate_or_profile_mutation","xcode_auth_flags_help_verified","manual_help_semantics_verified","manual_fixed_profile_verified","no_allow_single_attempt_approved","cleanup_revocation_plan_approved","observed_at","exception_expires_at","key_id","issuer","public_key_sha256","approval_ref","exception_target"))<=set(auth))
    need(auth["kind"]=="team" and auth["role"]=="Developer" and auth["active"] is True)
    need(auth["team_wide_scope"] is True and auth["explicit_one_use_exception"] is True and auth["scope_readback_complete"] is True)
    need(auth["identity_verified"] is True and auth["no_certificate_or_profile_mutation"] is True)
    need(auth["xcode_auth_flags_help_verified"] is True and auth["manual_help_semantics_verified"] is True
         and auth["manual_fixed_profile_verified"] is True and auth["no_allow_single_attempt_approved"] is True)
    need(auth["cleanup_revocation_plan_approved"] is True)
    need(type(now) is int and type(auth["observed_at"]) is int and 0<=now-auth["observed_at"]<=(1200 if operator_review else 60))
    need(type(auth["exception_expires_at"]) is int and 0<auth["exception_expires_at"]-now<=1200)
    if operator_review:need(auth["exception_expires_at"]-auth["observed_at"]<=1200)
    need(type(auth["key_id"]) is str and KEY.fullmatch(auth["key_id"]))
    need(type(auth["issuer"]) is str and ISSUER.fullmatch(auth["issuer"]))
    need(type(auth["public_key_sha256"]) is str and re.fullmatch("[0-9a-f]{64}",auth["public_key_sha256"]))
    need(type(auth["approval_ref"]) is str and re.fullmatch("Sentinel_[0-9a-f]{32}",auth["approval_ref"]))
    expected_exception={k:expected[k] for k in TARGET};expected_exception.update({k:auth[k] for k in EXCEPTION[len(TARGET):]})
    need(type(auth["exception_target"]) is dict and auth["exception_target"]==expected_exception)
    return tuple((k,expected_exception[k]) for k in EXCEPTION)+(("_expires_at",auth["exception_expires_at"]),)

def load_key(data,expected_sha):
    key=serialization.load_pem_private_key(data,password=None)
    need(isinstance(key,ec.EllipticCurvePrivateKey) and isinstance(key.curve,ec.SECP256R1))
    pub=key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    need(hashlib.sha256(pub).hexdigest()==expected_sha)
    return key

def make_jwt(key,grant_fields,path,now):
    # Scope exact GET relationship path, not an all-app API token.
    g=dict(grant_fields);need(type(now) is int and now<g["_expires_at"])
    need(path.startswith("/v1/") and "#" not in path)
    # Apple documents app-filtered GET /v1/betaTesters, NOT an app subroute.
    # Scope must contain the exact filter; never issue an unfiltered list token.
    if path.startswith("/v1/betaTesters"):
        need(valid_id(g["app_id"]) and path=="/v1/betaTesters?filter[apps]="+g["app_id"])
    else:need("?" not in path)
    header={"alg":"ES256","kid":g["key_id"],"typ":"JWT"}
    payload={"iss":g["issuer"],"iat":now,"exp":min(now+60,g["_expires_at"]),"aud":"appstoreconnect-v1","scope":["GET "+path]}
    msg=(base64url(canonical(header))+"."+base64url(canonical(payload))).encode("ascii")
    der=key.sign(msg,ec.ECDSA(hashes.SHA256()));r,s=utils.decode_dss_signature(der)
    return msg.decode()+"."+base64url(r.to_bytes(32,"big")+s.to_bytes(32,"big"))

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):raise Reject()
def https_get(url,jwt):
    # Not wired by default. No redirects, no proxy, bounded response/time.
    parsed=urllib.parse.urlsplit(url)
    need(parsed.scheme=="https" and parsed.netloc=="api.appstoreconnect.apple.com" and not parsed.fragment)
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    request=urllib.request.Request(url,method="GET",headers={"Authorization":"Bearer "+jwt,"Accept":"application/json"})
    with opener.open(request,timeout=10) as response:
        need(response.status==200 and response.geturl()==url)
        data=response.read(2*1024*1024+1);need(len(data)<=2*1024*1024)
    def unique(pairs):
        result={}
        for k,v in pairs:need(k not in result);result[k]=v
        return result
    return json.loads(data,object_pairs_hook=unique)

class ReadOnlyASC:
    def __init__(self,grant_fields,key,now,transport,diag=None):
        self.g=dict(grant_fields);self.key=key;self.now=now;self.transport=transport;self.diag=diag
        a=self.g["app_id"];b=self.g["group_id"];t=self.g["owner_tester_id"]
        need(all(valid_id(x) for x in (a,b,t)))
        self.paths={f"/v1/apps/{a}",f"/v1/apps/{a}/builds",f"/v1/apps/{a}/buildUploads",f"/v1/apps/{a}/betaGroups","/v1/betaTesters",f"/v1/betaGroups/{b}/betaTesters"}
    def mark(self,stage):
        if self.diag is not None:self.diag.mark(stage);self.diag.set_asc_category("RESPONSE_OR_POLICY_REJECTED")
    def _url(self,url,path):
        u=urllib.parse.urlsplit(url)
        need(u.scheme=="https" and u.netloc=="api.appstoreconnect.apple.com" and u.path==path and not u.fragment)
        params=urllib.parse.parse_qsl(u.query,keep_blank_values=True,strict_parsing=True) if u.query else []
        permitted={"cursor","limit"}|({"filter[apps]"} if path=="/v1/betaTesters" else set())
        need(all(k in permitted and v for k,v in params) and len({k for k,v in params})==len(params))
        if path=="/v1/betaTesters":need(dict(params).get("filter[apps]")==self.g["app_id"])
        return url
    def _fetch(self,url,path):
        need(path in self.paths)
        scope=path+"?filter[apps]="+self.g["app_id"] if path=="/v1/betaTesters" else path
        try:return self.transport(self._url(url,path),make_jwt(self.key,tuple(self.g.items()),scope,self.now()))
        except urllib.error.HTTPError as error:
            mapping={400:"HTTP_BAD_REQUEST",401:"HTTP_UNAUTHORIZED",403:"HTTP_FORBIDDEN",404:"HTTP_NOT_FOUND",429:"HTTP_RATE_LIMIT"}
            if self.diag is not None:self.diag.set_asc_category(mapping.get(error.code,"HTTP_SERVER_ERROR" if 500<=error.code<=599 else "HTTP_OTHER"))
            raise Reject() from None
        except (urllib.error.URLError,TimeoutError,ssl.SSLError,OSError):
            if self.diag is not None:self.diag.set_asc_category("HTTPS_TRANSPORT_ERROR")
            raise Reject() from None
    def all(self,path,typ):
        url=ORIGIN+path+("?"+urllib.parse.urlencode({"filter[apps]":self.g["app_id"]}) if path=="/v1/betaTesters" else "");seen=set();ids=set();rows=[];total=None
        for _ in range(100):
            need(url not in seen);seen.add(url)
            obj=self._fetch(url,path)
            need(type(obj) is dict and "errors" not in obj and type(obj["data"]) is list and type(obj["links"]) is dict)
            current_total=obj["meta"]["paging"]["total"]
            need(type(current_total) is int and 0<=current_total<=10000 and (total is None or current_total==total))
            total=current_total
            for row in obj["data"]:
                need(type(row) is dict and row["type"]==typ and valid_id(row["id"]) and row["id"] not in ids)
                ids.add(row["id"]);rows.append(row)
            nxt=obj["links"].get("next")
            if nxt is None:
                need(len(rows)==total);return rows
            need(type(nxt) is str);url=self._url(nxt,path)
        raise Reject()
    def initial(self):
        start=self.now();a=self.g["app_id"];b=self.g["group_id"];t=self.g["owner_tester_id"];p=f"/v1/apps/{a}"
        self.mark("ASC_APP");obj=self._fetch(ORIGIN+p,p)
        need(type(obj) is dict and "errors" not in obj and obj["data"]["type"]=="apps" and obj["data"]["id"]==a and obj["data"]["attributes"]["bundleId"]==self.g["bundle"])
        self.mark("ASC_BUILDS");builds=self.all(p+"/builds","builds")
        self.mark("ASC_UPLOADS");uploads=self.all(p+"/buildUploads","buildUploads")
        self.mark("ASC_DUPLICATE");need(builds==[] and uploads==[])
        self.mark("ASC_GROUPS");groups=self.all(p+"/betaGroups","betaGroups");need(len(groups)==1 and groups[0]["id"]==b)
        self.mark("ASC_GROUP_ATTRS");attr=groups[0]["attributes"];need(attr["isInternalGroup"] is True and attr["hasAccessToAllBuilds"] is False and attr["publicLinkEnabled"] is False)
        self.mark("ASC_APP_TESTERS");need([x["id"] for x in self.all("/v1/betaTesters","betaTesters")]==[t])
        self.mark("ASC_GROUP_TESTERS");need([x["id"] for x in self.all(f"/v1/betaGroups/{b}/betaTesters","betaTesters")]==[t])
        self.mark("ASC_PREFLIGHT_FRESHNESS");end=self.now();need(0<=end-start<=60)
        if self.diag is not None:self.diag.set_asc_category("PASS")
        return {"observed_at":end,"app_id":a,"bundle":self.g["bundle"],"owner_group_id":b,"owner_tester_id":t,"first_release_empty":True,"build_ids":[x["id"] for x in builds],"upload_ids":[x["id"] for x in uploads]}

# Process-local fixture ledger. Once an attempt is made, never retry even
# if Xcode output or Apple readback is inconclusive.
_BOUND={}

def bind_team(token,fields):
    need(id(token) not in _BOUND)
    _BOUND[id(token)]=(token,tuple((k,v) for k,v in fields))
def _bound(proposal,now):
    from direct_upload import decode_token
    token=proposal["release_token"];expected,digest=decode_token(token)
    record=_BOUND.get(id(token));need(record is not None and record[0] is token)
    fields=record[1];need(type(proposal["team_grant"]) is tuple and proposal["team_grant"]==fields)
    g=dict(fields);need(all(g[k]==expected[k] for k in TARGET) and now<g["_expires_at"])
    return token,expected,fields

def readback_unconfirmed(api):
    """Read-only current state; does not attribute a build to a request."""
    p=f"/v1/apps/{api.g['app_id']}"
    builds=api.all(p+"/builds","builds");uploads=api.all(p+"/buildUploads","buildUploads")
    return {"build_count":len(builds),"upload_count":len(uploads)}

def execute_once(proposal,archive,key_bytes,now,transport,runner,receipt_decoder=None,*,ledger=None,run_context=None):
    """Legacy receipt fixture only; no official Xcode upload ID guarantee."""
    need(callable(receipt_decoder))
    return _execute(proposal,archive,key_bytes,now,transport,runner,receipt_decoder,ledger=ledger,run_context=run_context)

def execute_apple_once(proposal,archive,key_bytes,now,transport,runner,*,ledger=None,run_context=None,operator_pin=None,clock_ns=time.time_ns,diag=None):
    """Explicit operator-pinned, no-receipt route; no default live transport."""
    need(operator_pin is not None)
    return _execute(proposal,archive,key_bytes,now,transport,runner,None,ledger=ledger,run_context=run_context,operator_pin=operator_pin,clock_ns=clock_ns,diag=diag)

def _execute(proposal,archive,key_bytes,now,transport,runner,receipt_decoder,*,ledger=None,run_context=None,operator_pin=None,clock_ns=time.time_ns,diag=None):
    """Isolated injectable adapter, never called by public CLI/workflow.
    Even a successful process exit is not delivery proof. No automatic retry.
    Actual receipt decoder/credential scope and manual no-provisioning auth
    require proof before wiring to a real runner.
    """
    import os,pathlib,tempfile,plistlib
    from archive_gate import fingerprint
    from upload_policy_model import exact
    def mark(stage):
        if diag is not None:diag.mark(stage)
    def boundary(state):
        if diag is not None:diag.set_upload_boundary(state)
    mark("UPLOAD_BOUND_TOKEN");token,expected,fields=_bound(proposal,now());g=dict(fields)
    need(g.get("_credential_mode") not in {"persistent","persistent-followup"})
    need((receipt_decoder is None or callable(receipt_decoder)) and callable(transport))
    from attempt_ledger import AttemptLedger
    need(type(ledger) is AttemptLedger)
    # Actual connected wrapper must derive this from the protected run env
    # and operator pin, not caller-selected release options.
    mark("UPLOAD_CONTEXT");required={"run_id","approved_run_id","run_attempt","commit","approved_commit","key_id","app_id","version","build"}
    need(type(run_context) is dict and set(run_context)==required)
    need(run_context["run_id"]==run_context["approved_run_id"]==expected["run_id"]
         and type(run_context["run_attempt"]) is int and run_context["run_attempt"]==1
         and run_context["commit"]==run_context["approved_commit"]==expected["commit"]
         and run_context["key_id"]==g["key_id"]
         and all(run_context[k]==expected[k] for k in ("app_id","version","build")))
    if operator_pin is not None:
        verify_operator_pin(operator_pin,expected,g,run_context,ledger)
    else:need(ledger.operator_pin is None)
    mark("UPLOAD_KEY");key=load_key(key_bytes,g["public_key_sha256"])
    api=ReadOnlyASC(fields,key,now,transport,diag)
    archive=pathlib.Path(archive)
    mark("UPLOAD_ARCHIVE_RECHECK");need(fingerprint(archive)==expected["archive_sha256"])
    options=proposal["options"]
    need(options["destination"]=="upload")
    exact(dict(options,destination="export"),expected)
    fresh=api.initial()
    need(0<=now()-fresh["observed_at"]<=60)
    # Mark attempted before invoking Xcode; an uncertain error must not resend.
    mark("UPLOAD_TEMP")
    with tempfile.TemporaryDirectory(prefix="internal-upload-") as td:
        root=pathlib.Path(td);keyfile=root/"key.p8";optfile=root/"UploadOptions.plist"
        def put(path,data):
            fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,"wb") as out:out.write(data)
        put(keyfile,key_bytes);put(optfile,plistlib.dumps(options))
        mark("UPLOAD_PRE_SEND");need(fingerprint(archive)==expected["archive_sha256"] and now()<g["_expires_at"])
        if now()-fresh["observed_at"]>60:
            fresh=api.initial()  # read-only refresh, never a second upload
        need(0<=now()-fresh["observed_at"]<=60 and now()<g["_expires_at"])
        argv=["xcodebuild","-exportArchive","-archivePath",str(archive),"-exportPath",str(root/"export"),"-exportOptionsPlist",str(optfile),
              "-authenticationKeyPath",str(keyfile),"-authenticationKeyID",g["key_id"],"-authenticationKeyIssuerID",g["issuer"]]
        mark("UPLOAD_RESERVE")
        if operator_pin is not None:
            started_ns=clock_ns();need(type(started_ns) is int and abs(started_ns//1000000000-now())<=1)
            attempt=ledger.reserve(expected,g["key_id"],g["issuer"],token.digest,run_context["run_attempt"],preflight=fresh,started_ns=started_ns)
        else:attempt=ledger.reserve(expected,g["key_id"],g["issuer"],token.digest,run_context["run_attempt"])
        boundary("RESERVED");result=None;attempt_result="XCODE_REJECTED_OR_UNKNOWN"
        try:
            if operator_pin is not None:
                mark("UPLOAD_CALL");boundary("CALL_BOUNDARY_ENTERED");returned=runner.run_upload(argv);boundary("CALL_RETURNED")
                need(returned in {"XCODE_RETURNED_SUCCESS","XCODE_EXIT_FAILURE","XCODE_REJECTED_OR_UNKNOWN"})
                attempt_result=returned
            else:
                output=runner.call(argv)
                attempt_result="XCODE_RETURNED_SUCCESS"
                # Legacy fixture decoder path only.
                if receipt_decoder is not None:
                    decoded=receipt_decoder(output)
                    from direct_upload import CONTRACT_FIELDS
                    whitelist=set(CONTRACT_FIELDS)|{"upload_id","release_contract_sha256","verified","run_bound"}
                    if type(decoded) is dict and set(decoded)==whitelist and all(decoded[k]==expected[k] and type(decoded[k]) is str for k in CONTRACT_FIELDS) and valid_id(decoded["upload_id"]) and decoded["verified"] is True and decoded["run_bound"] is True and decoded["release_contract_sha256"]==token.digest:
                        result={k:decoded[k] for k in whitelist}
        except BaseException:
            pass
        # Only the successful runner/validated decoder path can register
        # a receipt. Unknown/failure is consumed and cannot be re-registered.
        mark("UPLOAD_LEDGER_COMPLETE");ledger._complete(attempt,token.digest,result,attempt_result if operator_pin is not None else None)
        mark("UPLOAD_READBACK")
        try:
            if operator_pin is not None:
                current={"apple_receive_state":apple_received_readback(api,token,ledger,attempt)}
            else:
                current=readback_unconfirmed(api)
                if result is not None:current["receipt_state"]=verified_readback(api,token,ledger,attempt)
        except BaseException:current=None
        # No external/group mutation; only readback. An owner group with auto
        # distribution OFF must be attached separately and explicitly approved.
        return {"state":"UPLOAD_ATTEMPT_REQUIRES_RECEIPT_READBACK","attempt_id":attempt,"receipt_registered":result is not None,"readback":current,"xcode_result":attempt_result,"no_retry":True,"key_revocation_and_secret_removal_required":True}

def verified_readback(api,token,ledger,attempt_id):
    """Receipt-bound GET-only readback. Does not assign tester/group."""
    from direct_upload import decode_token,observed,CONTRACT_FIELDS
    from attempt_ledger import AttemptLedger
    need(type(ledger) is AttemptLedger)
    expected,digest=decode_token(token);start=api.now()
    receipt=ledger.get_receipt(attempt_id,digest,expected["run_id"])
    if receipt is None:return "UNATTRIBUTED"
    need(all(receipt[k]==expected[k] for k in CONTRACT_FIELDS)
         and receipt["release_contract_sha256"]==digest and receipt["verified"] is True and receipt["run_bound"] is True)
    root=f"/v1/apps/{expected['app_id']}"
    uploads=api.all(root+"/buildUploads","buildUploads")
    builds=api.all(root+"/builds","builds")
    groups=api.all(root+"/betaGroups","betaGroups");need(len(groups)==1 and groups[0]["id"]==expected["group_id"])
    attr=groups[0]["attributes"];need(attr["isInternalGroup"] is True and attr["hasAccessToAllBuilds"] is False and attr["publicLinkEnabled"] is False)
    need([x["id"] for x in api.all("/v1/betaTesters","betaTesters")]==[expected["owner_tester_id"]])
    need([x["id"] for x in api.all(f"/v1/betaGroups/{expected['group_id']}/betaTesters","betaTesters")]==[expected["owner_tester_id"]])
    need(len(uploads)==len(builds)==1 and uploads[0]["id"]==receipt["upload_id"])
    upload=uploads[0];build=builds[0]
    uid=upload["id"];bid=build["id"];need(valid_id(uid) and valid_id(bid))
    detailpath=f"/v1/buildUploads/{uid}"
    api.paths.add(detailpath)
    detail=api._fetch(ORIGIN+detailpath,detailpath)["data"]
    need(detail["type"]=="buildUploads" and detail["id"]==uid)
    ua=detail["attributes"];need(ua["cfBundleShortVersionString"]==expected["version"] and ua["cfBundleVersion"]==expected["build"] and ua["platform"]=="IOS")
    link=detail["relationships"]["build"]["data"];need(link=={"type":"builds","id":bid})
    ba=build["attributes"];need(ba["version"]==expected["build"] and ba["processingState"]=="VALID" and ba["buildAudienceType"]=="INTERNAL_ONLY" and ba["expired"] is False)
    gpath=f"/v1/builds/{bid}/betaGroups";ipath=f"/v1/builds/{bid}/individualTesters";api.paths.update((gpath,ipath))
    groups=api.all(gpath,"betaGroups");need(api.all(ipath,"betaTesters")==[])
    appgroups=api.all(root+"/betaGroups","betaGroups")
    need(len(appgroups)==1 and appgroups[0]["id"]==expected["group_id"])
    attr=appgroups[0]["attributes"];need(attr["isInternalGroup"] is True and attr["hasAccessToAllBuilds"] is False and attr["publicLinkEnabled"] is False)
    group_members=api.all(f"/v1/betaGroups/{expected['group_id']}/betaTesters","betaTesters")
    need([x["id"] for x in group_members]==[expected["owner_tester_id"]])
    need([x["id"] for x in api.all("/v1/betaTesters","betaTesters")]==[expected["owner_tester_id"]])
    end=api.now();need(0<=end-start<=60)
    if not groups:return "INTERNAL_BUILD_VERIFIED_UNASSIGNED"
    need([x["id"] for x in groups]==[expected["group_id"]])
    snapshot=dict(app_id=expected["app_id"],bundle=expected["bundle"],version=expected["version"],build=expected["build"],
      processing_state="VALID",audience="INTERNAL_ONLY",membership_complete=True,tester_ids=[expected["owner_tester_id"]],
      group_ids=[expected["group_id"]],public_or_external_assignment=False,individual_assignments=[],observed_at=end,
      upload_id=uid,build_id=bid,upload_linked_build_id=bid,upload_build_binding_verified=True,uploads_complete=True,
      builds_complete=True,groups_complete=True,individual_assignments_complete=True,owner_group_membership_reverified=True,no_auto_distribution=True)
    return observed(snapshot,token,receipt,end)

def lifecycle_confirmed(proposal,evidence):
    """Manual/privileged cleanup readback only; never revokes or deletes itself."""
    token=proposal["release_token"]
    record=_BOUND.get(id(token));need(record is not None and record[0] is token)
    g=dict(record[1])
    need(evidence["key_id"]==g["key_id"] and evidence["issuer"]==g["issuer"] and evidence["run_id"]==g["run_id"] and evidence["approval_ref"]==g["approval_ref"])
    need(evidence["key_revoked_confirmed"] is True and evidence["environment_secret_deleted_confirmed"] is True
         and evidence["approval_pins_cleared"] is True and evidence["temp_key_cleanup_confirmed"] is True)
    return "ONE_USE_KEY_CLEANUP_VERIFIED"

def verify_operator_pin(pin,expected,grant_fields,run_context,ledger):
    # Real caller derives this from protected environment and owner record,
    # not from public workflow_inputs. This is an explicit operator trust model:
    # no second dispatch/re-pin of the same release/key is authorized.
    fields=set(TARGET)|{"key_id","public_key_sha256","approval_ref","run_attempt",
      "operator_recorded_once","operator_no_repin","protected_main","owner_environment_reviewed",
      "same_repo_concurrency","cancel_in_progress","one_use_key"}
    need(type(pin) is dict and set(pin)==fields and ledger.operator_pin==canonical(pin).decode("ascii"))
    need(all(type(pin[k]) is str and pin[k]==expected[k] for k in TARGET))
    need(all(type(pin[k]) is str and pin[k]==grant_fields[k] for k in ("key_id","public_key_sha256","approval_ref")))
    need(type(pin["run_attempt"]) is int and pin["run_attempt"]==run_context["run_attempt"]==1)
    for k in ("operator_recorded_once","operator_no_repin","protected_main","owner_environment_reviewed","same_repo_concurrency","one_use_key"):
        need(pin[k] is True)
    need(pin["cancel_in_progress"] is False)

def timestamp_ns(value):
    import datetime as dt
    need(type(value) is str and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})",value))
    parsed=dt.datetime.fromisoformat(value.replace("Z","+00:00"))
    delta=parsed.astimezone(dt.timezone.utc)-dt.datetime(1970,1,1,tzinfo=dt.timezone.utc)
    return (delta.days*86400+delta.seconds)*1000000000+delta.microseconds*1000

def apple_received_readback(api,token,ledger,attempt_id):
    """Independent received-record observation; never proves sender attribution."""
    from direct_upload import decode_token
    from attempt_ledger import AttemptLedger
    need(type(ledger) is AttemptLedger)
    expected,digest=decode_token(token)
    obs=ledger.observation(attempt_id,digest,expected["run_id"])
    if obs is None:return "UNATTRIBUTED_NO_ATTEMPT"
    old=obs["preflight"];start=api.now();root=f"/v1/apps/{expected['app_id']}"
    need(old["first_release_empty"] is True and old["build_ids"]==[] and old["upload_ids"]==[])
    need(old["app_id"]==expected["app_id"] and old["bundle"]==expected["bundle"])
    obj=api._fetch(ORIGIN+root,root)["data"]
    need(obj["type"]=="apps" and obj["id"]==expected["app_id"] and obj["attributes"]["bundleId"]==expected["bundle"])
    uploads=api.all(root+"/buildUploads","buildUploads")
    builds=api.all(root+"/builds","builds")
    groups=api.all(root+"/betaGroups","betaGroups");need(len(groups)==1 and groups[0]["id"]==expected["group_id"])
    attr=groups[0]["attributes"];need(attr["isInternalGroup"] is True and attr["hasAccessToAllBuilds"] is False and attr["publicLinkEnabled"] is False)
    need([x["id"] for x in api.all("/v1/betaTesters","betaTesters")]==[expected["owner_tester_id"]])
    need([x["id"] for x in api.all(f"/v1/betaGroups/{expected['group_id']}/betaTesters","betaTesters")]==[expected["owner_tester_id"]])
    if not uploads and not builds:return "NO_APPLE_RECORD_OBSERVED"
    need(len(uploads)==1 and len(builds)<=1)
    uid=uploads[0]["id"];need(valid_id(uid) and uid not in old["upload_ids"])
    detailpath=f"/v1/buildUploads/{uid}";api.paths.add(detailpath)
    detail=api._fetch(ORIGIN+detailpath,detailpath)["data"]
    need(detail["type"]=="buildUploads" and detail["id"]==uid)
    ua=detail["attributes"]
    need(ua["cfBundleShortVersionString"]==expected["version"] and ua["cfBundleVersion"]==expected["build"] and ua["platform"]=="IOS")
    need(obs["started_ns"]<=timestamp_ns(ua["createdDate"])<=(api.now()+1)*1000000000-1)
    relation=detail.get("relationships",{}).get("build",{}).get("data")
    if not builds:
        need(relation is None and 0<=api.now()-start<=60)
        return "APPLE_UPLOAD_RECORD_OBSERVED_UNATTRIBUTED_PENDING"
    build=builds[0];bid=build["id"]
    need(valid_id(bid) and bid not in old["build_ids"] and relation=={"type":"builds","id":bid})
    ba=build["attributes"];need(ba["version"]==expected["build"] and ba["expired"] is False)
    prepath=f"/v1/builds/{bid}/preReleaseVersion";api.paths.add(prepath)
    pre=api._fetch(ORIGIN+prepath,prepath)["data"]
    need(pre["type"]=="preReleaseVersions" and valid_id(pre["id"]) and pre["attributes"]["version"]==expected["version"] and pre["attributes"]["platform"]=="IOS")
    need(0<=api.now()-start<=60)
    if ba["processingState"]!="VALID":
        need(ba["processingState"]=="PROCESSING")
        return "APPLE_BUILD_PROCESSING_UNATTRIBUTED"
    need(ba["buildAudienceType"]=="INTERNAL_ONLY")
    # No claim of sender attribution even when Xcode returned exit zero.
    return "APPLE_INTERNAL_BUILD_VALID_UNATTRIBUTED"


class DirectXcodeRunner:
    """No default invocation. Actual runner integration requires owner approval.
    Captures no CLI text/receipt; distinguishes confirmed exit from timeout.
    """
    def __init__(self,timeout=180):need(type(timeout) is int and 0<timeout<=540);self.timeout=timeout
    def run_upload(self,argv):
        import subprocess,os,signal
        need(type(argv) is list and len(argv)==14 and argv[:2]==["xcodebuild","-exportArchive"])
        need(argv[2::2]==["-archivePath","-exportPath","-exportOptionsPlist","-authenticationKeyPath","-authenticationKeyID","-authenticationKeyIssuerID"])
        proc=None
        try:
            proc=subprocess.Popen(argv,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
            rc=proc.wait(timeout=self.timeout)
            return "XCODE_RETURNED_SUCCESS" if rc==0 else "XCODE_EXIT_FAILURE" if rc>0 else "XCODE_REJECTED_OR_UNKNOWN"
        except BaseException:
            if proc is not None:
                try:os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:pass
                try:proc.wait(timeout=2)
                except BaseException:pass
            return "XCODE_REJECTED_OR_UNKNOWN"
