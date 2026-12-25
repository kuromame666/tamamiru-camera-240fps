"""Protected-env factory; generic names only. No default CLI/dispatch wiring."""
from upload_policy_model import need
from team_adapter import TARGET
def operator_mode(env,expected,grant_fields):
    g=dict(grant_fields)
    # Source owner_signing.guard/source_gate must have succeeded in the same
    # protected sign job before this factory receives the secret-bearing env.
    need(env.get("UPLOAD_MODE")=="internal-only-one-shot")
    need(env.get("UPLOAD_OWNER_EXPLICIT_APPROVAL")=="true")
    need(env.get("GITHUB_RUN_ID")==env.get("UPLOAD_APPROVED_RUN_ID")==expected["run_id"])
    need(env.get("GITHUB_RUN_ATTEMPT")=="1" and env.get("GITHUB_SHA")==env.get("UPLOAD_APPROVED_COMMIT")==expected["commit"])
    fields={"APP_ID":"app_id","BUNDLE":"bundle","VERSION":"version","BUILD":"build","GROUP_ID":"group_id","OWNER_TESTER_ID":"owner_tester_id"}
    for label,k in fields.items():need(env.get("UPLOAD_APPROVED_"+label)==expected[k])
    for label,k in (("KEY_ID","key_id"),("PUBLIC_KEY_SHA256","public_key_sha256"),("APPROVAL_REF","approval_ref")):need(env.get("UPLOAD_APPROVED_"+label)==g[k])
    # These are owner-reviewed operational promises; actual GitHub settings
    # must be independently verified, not inferred from strings alone.
    for field in ("OPERATOR_RECORDED_ONCE","OPERATOR_NO_REPIN","PROTECTED_MAIN","OWNER_ENVIRONMENT_REVIEWED","SAME_REPO_CONCURRENCY","ONE_USE_KEY"):
        need(env.get("UPLOAD_"+field)=="true")
    need(env.get("UPLOAD_CANCEL_IN_PROGRESS")=="false")
    pin={k:expected[k] for k in TARGET};pin.update({k:g[k] for k in ("key_id","public_key_sha256","approval_ref")})
    pin.update(run_attempt=1,operator_recorded_once=True,operator_no_repin=True,protected_main=True,owner_environment_reviewed=True,same_repo_concurrency=True,cancel_in_progress=False,one_use_key=True)
    context=dict(run_id=env["GITHUB_RUN_ID"],approved_run_id=env["UPLOAD_APPROVED_RUN_ID"],run_attempt=1,commit=env["GITHUB_SHA"],approved_commit=env["UPLOAD_APPROVED_COMMIT"],key_id=g["key_id"],app_id=expected["app_id"],version=expected["version"],build=expected["build"])
    return context,pin
