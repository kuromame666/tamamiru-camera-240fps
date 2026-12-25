"""Explicit build2-only live integration. No action unless actual provider
probe, immutable seed, reservation and protected owner release are pinned."""
import json,re,time,os
import owner_signing as sign
from upload_policy_model import need
from persistent import load_binding,run_guard,MODE_UPLOAD
from github_reservation import GitHub,policy_probe,PROBE,get,shared,actual_reserve
from build2_release import Build2Gate,owner_review,digest,_ref,REF1,REF2,VERSION,BUILD,HEX40,HEX64
from team_adapter import TARGET,https_get,DirectXcodeRunner
def receipt(env):
    need(env.get("RESERVATION_RECEIPT_STATE")=="NEW_REF_CONFIRMED")
    need(env.get("RESERVATION_RECEIPT_REF")==REF2 and env.get("RESERVATION_RECEIPT_COMMIT")==env["GITHUB_SHA"])
    need(env.get("RESERVATION_RECEIPT_RUN")==env["GITHUB_RUN_ID"] and env.get("RESERVATION_RECEIPT_ATTEMPT")=="1")
    return {"ref":REF2,"commit":env["GITHUB_SHA"],"run_id":env["GITHUB_RUN_ID"],"attempt":1,"reservation":"NEW_REF_CONFIRMED"}
def guard(env,now):
    run_guard(env,MODE_UPLOAD,now,allow_build2=True)
    need(env.get("ASC_APPROVED_BUILD")==BUILD and env.get("ASC_APPROVED_VERSION")==VERSION)
    receipt(env)
    need(env.get("ASC_OWNER_UI_REVIEWED")=="true" and env.get("ASC_NEW_NUMBER_EXCLUSIVE_APPROVED")=="true")
    for k in ("ASC_OWNER_UI_EVIDENCE_SHA256","ASC_OWNER_UI_CONTRACT_SHA256","RESERVATION_BUILD2_APPROVAL_SHA256","RESERVATION_PROBE_EVIDENCE_SHA256","RESERVATION_POLICY_UI_SHA256"):get(env,k,"[0-9a-f]{64}")
    need(env.get("RESERVATION_PROBE_VERIFIED")=="true")
    need(0<=now-int(get(env,"ASC_OWNER_UI_OBSERVED_AT","[1-9][0-9]*"))<=1200)
def make_gate(env,secret,q,backend,now=lambda:int(time.time()),transport=https_get,runner=None,diag=None):
    guard(env,now())
    rule,ui,seed=shared(env,backend)
    expected,fields,key=load_binding(secret,env,MODE_UPLOAD,now(),allow_build2=True)
    need(all(expected[k]==q[k] for k in ("bundle","version","build")))
    expected.update(team=q["team"],profile_uuid=q["profile_uuid"])
    record={k:expected[k] for k in TARGET}
    record.update(observed_at=int(env["ASC_OWNER_UI_OBSERVED_AT"]),ui_group_evidence_sha256=env["ASC_OWNER_UI_EVIDENCE_SHA256"],new_number_approval_sha256=env["RESERVATION_BUILD2_APPROVAL_SHA256"],only_internal_group=True,manual_assignment=True,no_external_or_auto=True,no_prior_build2_send=True,old_build1_never_retry=True,operator_exclusive=True)
    pins=dict(owner_review_sha256=env["ASC_OWNER_UI_CONTRACT_SHA256"],review_expires_at=min(int(env["ASC_APPROVED_UNTIL"]),record["observed_at"]+1200),run_id=expected["run_id"],commit=expected["commit"],repository_id=env["GITHUB_REPOSITORY_ID"],old_seed_commit=seed,ruleset_id=rule,governance_evidence_sha256=ui)
    owner_review(expected,record,pins,now())
    import xcode_help_probe
    need(xcode_help_probe.run(require_manual=True)==0)
    checked=receipt(env);used=False
    # Read-only sender receives exact needs outputs, not a write token. The
    # atomically created ref has already consumed the version. Never reserve
    # or update in the signing job, even if Apple did not receive the upload.
    def claim(expected2,record2,pins2,clock):
        nonlocal used
        need(not used and all(expected2[k]==expected[k] for k in TARGET))
        used=True
        guard(env,clock());owner_review(expected2,record2,pins2,clock())
        shared(env,backend)
        status,obj=backend.read_ref(REF2);need(status==200);_ref(obj,REF2,expected2["commit"])
        need(receipt(env)==checked)
        return dict(checked)
    gate=Build2Gate(expected,fields,key,env,now,transport,runner or DirectXcodeRunner(),record,pins,backend,diag,claim_fn=claim)
    gate.preflight()
    return gate
