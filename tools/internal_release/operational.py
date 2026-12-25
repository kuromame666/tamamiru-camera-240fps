"""Explicit owner-reviewed internal upload, separate from default local signature."""
import base64,json,os,pathlib,plistlib,time,re
import owner_signing as sign
from upload_policy_model import need,exact
from archive_gate import fingerprint
from direct_upload import issue_operational,revoke
from team_adapter import grant,load_key,bind_team,execute_apple_once,https_get,DirectXcodeRunner,ReadOnlyASC,TARGET,EXCEPTION
from attempt_ledger import AttemptLedger
from operator_mode import operator_mode
UPLOAD_SECRETS=("UPLOAD_CONTRACT_B64","UPLOAD_API_KEY_B64")
def preguard(env):
    sign.guard(env)
    need(env.get("UPLOAD_MODE")=="internal-only-one-shot")
    need(re.fullmatch("[1-9][0-9]*",env.get("GITHUB_RUN_ID","")) and env["GITHUB_RUN_ID"]==env.get("UPLOAD_APPROVED_RUN_ID"))
def blob(value):
    need(type(value) is str and 0<len(value)<=65536)
    result=base64.b64decode(value,validate=True)
    need(base64.b64encode(result).decode("ascii")==value)
    return result
def unique(pairs):
    r={}
    for k,v in pairs:need(k not in r);r[k]=v
    return r
def make_gate(env,inputs,q,now=lambda:int(time.time()),transport=https_get,runner=None,diag=None):
    preguard(env)
    c=json.loads(blob(inputs["UPLOAD_CONTRACT_B64"]),object_pairs_hook=unique)
    need(type(c) is dict and set(c)==set(TARGET)|{"key_id","issuer","public_key_sha256","approval_ref","observed_at","exception_expires_at","attestations"})
    needs={"developer_team_key_readback","team_scope_exception","owner_mapping_verified","protected_environment_reviewed","operator_recorded_once","operator_no_repin","same_repo_concurrency","no_other_upload","one_use_key","no_provisioning_mutation","manual_fixed_profile","no_allow_single_attempt","reexport_not_same_ipa","revoke_and_remove_secrets"}
    need(type(c["attestations"]) is dict and set(c["attestations"])==needs and all(v is True for v in c["attestations"].values()))
    expected={k:c[k] for k in TARGET}
    need(expected["run_id"]==env["GITHUB_RUN_ID"] and expected["commit"]==env["GITHUB_SHA"])
    need(all(type(expected[k]) is str and expected[k] for k in TARGET))
    need(all(expected[k]==q[k] for k in ("bundle","version","build")))
    expected.update(team=q["team"],profile_uuid=q["profile_uuid"])
    auth=dict(kind="team",role="Developer",active=True,team_wide_scope=True,explicit_one_use_exception=True,scope_readback_complete=True,identity_verified=True,no_certificate_or_profile_mutation=True,xcode_auth_flags_help_verified=True,manual_help_semantics_verified=True,manual_fixed_profile_verified=True,no_allow_single_attempt_approved=True,cleanup_revocation_plan_approved=True)
    auth.update({k:c[k] for k in ("key_id","issuer","public_key_sha256","approval_ref","observed_at","exception_expires_at")})
    auth["exception_target"]={k:c[k] for k in EXCEPTION}
    # Owner's private record supplies credential role/scope evidence; actual key fingerprint is independently checked.
    fields=grant(auth,expected,now(),operator_review=True);key=blob(inputs["UPLOAD_API_KEY_B64"]);load_key(key,c["public_key_sha256"])
    # Re-run actual help validation inside the secret-bearing CLI, not simply trust workflow order.
    import xcode_help_probe as helper
    need(helper.run(require_manual=True)==0)
    return OperationalGate(expected,fields,key,env,now,transport,runner or DirectXcodeRunner(),diag)
class OperationalGate:
    def __init__(self,expected,fields,key,env,now,transport,runner,diag=None):
        self.expected=dict(expected);self.fields=fields;self.key=key;self.env=dict(env)
        self.now=now;self.transport=transport;self.runner=runner;self.phase="initial";self.result=None;self.token=None;self.diag=diag
    def mark(self,stage):
        if self.diag is not None:self.diag.mark(stage)
    def preflight(self):
        need(self.phase=="initial")
        self.mark("UPLOAD_KEY")
        key=load_key(self.key,dict(self.fields)["public_key_sha256"])
        # Read-only initial check before spending time signing. Fresh complete
        # GET is still repeated by execute_apple_once immediately before send.
        api=ReadOnlyASC(self.fields,key,self.now,self.transport,self.diag)
        api.initial()
    def before_archive_validation(self,path):
        need(self.phase=="initial");self.archive=path;self.digest=fingerprint(path);self.phase="archive"
    def after_archive(self,path,contract):
        need(self.phase=="archive" and path==self.archive and fingerprint(path)==self.digest)
        need(set(contract)=={"bundle","team","profile_uuid","leaf_sha1","version","build"})
        need(all(contract[k]==self.expected[k] for k in ("bundle","team","profile_uuid","version","build")))
        need(re.fullmatch("[0-9A-F]{40}",contract["leaf_sha1"],re.I))
        self.expected["leaf_sha1"]=contract["leaf_sha1"];self.contract=dict(contract);self.phase="validated"
    def after_export(self,path):
        need(self.phase=="validated" and path==self.archive and fingerprint(path)==self.digest);self.phase="exported"
    def verified(self,path,options,ipa,contract):
        self.mark("UPLOAD_ARCHIVE_FINGERPRINT");need(self.phase=="exported" and path==self.archive and fingerprint(path)==self.digest)
        self.mark("UPLOAD_CONTRACT");need(contract==self.contract and ipa.is_file() and not ipa.is_symlink())
        expected=dict(self.expected,archive_sha256=self.digest)
        self.mark("UPLOAD_OPTIONS");opts=plistlib.loads(options.read_bytes());exact(opts,expected)
        # Bind immutable source, run, release and archive verified by current native sign path.
        self.mark("UPLOAD_TOKEN");proposal=issue_operational(expected,opts,self.fields,dict(native_archive_metadata_verified=True,native_archive_signature_verified=True,local_ipa_verified=True,same_archive_verified=True,source_run_verified=True,manual_help_verified=True,owner_grant_verified=True))
        self.token=proposal["release_token"]
        f=dict(self.fields);env=dict(self.env)
        env.update(UPLOAD_OWNER_EXPLICIT_APPROVAL="true",UPLOAD_APPROVED_COMMIT=expected["commit"],UPLOAD_CANCEL_IN_PROGRESS="false")
        for label,k in (("APP_ID","app_id"),("BUNDLE","bundle"),("VERSION","version"),("BUILD","build"),("GROUP_ID","group_id"),("OWNER_TESTER_ID","owner_tester_id")):env["UPLOAD_APPROVED_"+label]=expected[k]
        for label,k in (("KEY_ID","key_id"),("PUBLIC_KEY_SHA256","public_key_sha256"),("APPROVAL_REF","approval_ref")):env["UPLOAD_APPROVED_"+label]=f[k]
        for label in ("OPERATOR_RECORDED_ONCE","OPERATOR_NO_REPIN","PROTECTED_MAIN","OWNER_ENVIRONMENT_REVIEWED","SAME_REPO_CONCURRENCY","ONE_USE_KEY"):env["UPLOAD_"+label]="true"
        self.mark("UPLOAD_OPERATOR_PIN");ctx,pin=operator_mode(env,expected,self.fields)
        self.mark("UPLOAD_LEDGER");ledger=AttemptLedger(path.parent/"attempt.sqlite",operator_pin=pin)
        self.result=execute_apple_once(proposal,path,self.key,self.now,self.transport,self.runner,ledger=ledger,run_context=ctx,operator_pin=pin,diag=self.diag)
        self.phase="attempted"
    def abort(self):
        if self.token is not None:revoke(self.token)
        self.phase="aborted"
    def after_cleanup(self):
        need(self.phase=="attempted" and self.result is not None);self.phase="complete"
        if self.token is not None:revoke(self.token)
    def emit(self):
        need(self.phase=="complete")
        r=self.result
        states={"NO_APPLE_RECORD_OBSERVED","APPLE_UPLOAD_RECORD_OBSERVED_UNATTRIBUTED_PENDING","APPLE_BUILD_PROCESSING_UNATTRIBUTED","APPLE_INTERNAL_BUILD_VALID_UNATTRIBUTED"}
        x=r["xcode_result"];need(x in {"XCODE_RETURNED_SUCCESS","XCODE_EXIT_FAILURE","XCODE_REJECTED_OR_UNKNOWN"})
        a=(r["readback"] or {}).get("apple_receive_state")
        print(x);print(a if a in states else "APPLE_READBACK_UNCONFIRMED")
        print("REVOKE_ONE_USE_KEY_REMOVE_SECRETS_NO_RETRY")
        return 0 if x=="XCODE_RETURNED_SUCCESS" and a in states-{"NO_APPLE_RECORD_OBSERVED"} else 2
