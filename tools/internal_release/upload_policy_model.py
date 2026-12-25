"""Offline normalized-evidence gate. No API client, key handling, upload or commands."""
import re
class Reject(Exception):pass
def need(condition):
    if not condition:raise Reject()
def exact(local_options,expected):
    fields={"method","destination","testFlightInternalTestingOnly","signingStyle","teamID","manageAppVersionAndBuildNumber","provisioningProfiles","signingCertificate"}
    need(set(local_options)==fields)
    need(local_options["testFlightInternalTestingOnly"] is True and local_options["manageAppVersionAndBuildNumber"] is False)
    need(local_options=={"method":"app-store-connect","destination":"export","testFlightInternalTestingOnly":True,
        "signingStyle":"manual","teamID":expected["team"],"manageAppVersionAndBuildNumber":False,
        "provisioningProfiles":{expected["bundle"]:expected["profile_uuid"]},"signingCertificate":expected["leaf_sha1"]})
def preflight(s,e,now):
    """Only trusted, complete API reads normalized by a future separately reviewed adapter."""
    need(s["app_id"]==e["app_id"] and s["bundle"]==e["bundle"])
    need(s["app_id_verified"] is True and s["owner_mapping_verified"] is True)
    need(type(now) is int and type(s["observed_at"]) is int and 0<=now-s["observed_at"]<=60)
    for key in ("groups_complete","builds_complete","uploads_complete","membership_complete","individual_assignments_complete"):
        need(s[key] is True)
    groups=s["groups"]
    need(isinstance(groups,list) and len(groups)==1)
    g=groups[0]
    need(g["id"]==e["group_id"] and g["app_id"]==e["app_id"] and g["internal"] is True
         and g["auto_all_builds"] is False and g["public_link"] is False and g["tester_ids"]==[e["owner_tester_id"]])
    # Do not assume a group listing establishes all individual test access.
    need(s["individual_auto_assignment"] is False and s["public_or_external_assignment"] is False)
    for k in ("builds","uploads"):
        rows=s[k];need(isinstance(rows,list))
        ids=set()
        for row in rows:
            need(isinstance(row["id"],str) and row["id"] and row["id"] not in ids and row["app_id"]==e["app_id"])
            ids.add(row["id"])
            need(isinstance(row["version"],str) and row["version"] and isinstance(row["build"],str) and row["build"] and isinstance(row["platform"],str) and bool(row["platform"]))
            # Conservative: duplicate version/build across any platform, even failed/expired.
            need((row["version"],row["build"])!=(e["version"],e["build"]))
            if k=="uploads":need(row["settled"] is True)
    need(s["no_concurrent_upload"] is True)
def prepare(evidence,expected,local_options,now,*,team_no_allow_trial=False):
    """Construct proposed export options only. Nothing is dispatched."""
    for k in ("syntax_probe_verified","settings_verified","qa_exact_commit","owner_approved_upload",
      "owner_accepted_reexport_not_same_ipa",
      "local_signed_ipa_verified","archive_same_and_frozen","archive_signature_identity_verified",
      "version_build_match","no_other_runner"):
        need(evidence[k] is True)
    if team_no_allow_trial:
        # This is a single explicitly approved no-allow attempt, not a claim
        # that authenticated upload without provisioning has already succeeded.
        need(evidence["manual_no_mutation_auth_proven"] is False
             and evidence["key_current_and_least_privilege"] is False
             and evidence["manual_no_mutation_attempt_approved"] is True
             and evidence["team_scope_exception_verified"] is True)
    else:
        need(evidence["manual_no_mutation_auth_proven"] is True
             and evidence["key_current_and_least_privilege"] is True)
    need(evidence["allow_provisioning_updates"] is False)
    need(evidence["source_sha"]==expected["commit"] and type(evidence["run_attempt"]) is int and evidence["run_attempt"]==1)
    need(re.fullmatch(r"[0-9a-f]{64}",expected["archive_sha256"]) is not None
        and evidence["archive_sha_before_export"]==expected["archive_sha256"]
        and evidence["archive_sha_after_local_export"]==expected["archive_sha256"]
        and evidence["archive_sha_before_upload"]==expected["archive_sha256"])
    exact(local_options,expected)
    preflight(evidence["asc_snapshot"],expected,now)
    options=dict(local_options);options["destination"]="upload"
    need(set(options)==set(local_options) and {k for k in options if options[k]!=local_options[k]}=={"destination"})
    return options
def postcondition(s,e,receipt,now):
    """Observation before reporting; not an upload/add-tester operation."""
    need(s["app_id"]==e["app_id"] and s["bundle"]==e["bundle"] and s["version"]==e["version"] and s["build"]==e["build"])
    need(type(now) is int and type(s["observed_at"]) is int and 0<=now-s["observed_at"]<=60)
    need(receipt["verified"] is True and receipt["run_bound"] is True and receipt["app_id"]==e["app_id"])
    need(receipt["version"]==e["version"] and receipt["build"]==e["build"])
    need(isinstance(receipt["upload_id"],str) and bool(receipt["upload_id"]))
    need(s["upload_id"]==receipt["upload_id"] and s["upload_build_binding_verified"] is True)
    need(isinstance(s["build_id"],str) and bool(s["build_id"]) and s["upload_linked_build_id"]==s["build_id"])
    for k in ("uploads_complete","builds_complete","groups_complete","individual_assignments_complete"):
        need(s[k] is True)
    need(s["processing_state"]=="VALID" and s["audience"]=="INTERNAL_ONLY")
    need(s["membership_complete"] is True and s["tester_ids"]==[e["owner_tester_id"]] and s["group_ids"]==[e["group_id"]]
         and s["public_or_external_assignment"] is False and s["individual_assignments"]==[])
