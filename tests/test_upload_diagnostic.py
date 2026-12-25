import pathlib,sys,runpy,copy,io,contextlib,time,urllib.error,urllib.parse,json,base64
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/"tools/internal_release"),str(ROOT/"tools")]
ns=runpy.run_path(str(ROOT/"tests/test_internal_release.py"))
from operational import make_gate
from team_adapter import ReadOnlyASC,load_key,Reject,ORIGIN
import owner_signing as sign
n=0;t=time.perf_counter()
def ck(x):
 global n
 assert x;n+=1
def reject(f):
 global n
 try:f()
 except (Reject,KeyError,TypeError,ValueError,sign.Gate):n+=1;return
 raise AssertionError("accepted")
q,e,c,inp,items,Runner=[ns[x] for x in ("q","e","c","inp","items","Runner")]
# Direct diagnostic transport model: exact HTTP status, never emit arbitrary URL/body.
for code,cat in ((400,"HTTP_BAD_REQUEST"),(401,"HTTP_UNAUTHORIZED"),(403,"HTTP_FORBIDDEN"),(404,"HTTP_NOT_FOUND"),(429,"HTTP_RATE_LIMIT"),(503,"HTTP_SERVER_ERROR"),(418,"HTTP_OTHER")):
 diag=sign.Diagnostic()
 def transport(url,jwt,code=code):raise urllib.error.HTTPError(url,code,"SYNTHETIC_SECRET_PAYLOAD",{},None)
 with patch("xcode_help_probe.run",return_value=0):
  gate=make_gate(e,inp(c),q,lambda:int(time.time()),transport,Runner("XCODE_EXIT_FAILURE"),diag)
 api=ReadOnlyASC(gate.fields,load_key(gate.key,dict(gate.fields)["public_key_sha256"]),gate.now,transport,diag)
 reject(api.initial);ck(diag.stage=="ASC_APP" and diag.asc_category==cat and diag.upload_boundary=="NOT_ENTERED")
 out=io.StringIO()
 with contextlib.redirect_stderr(out):diag.emit()
 ck("SYNTHETIC_SECRET_PAYLOAD" not in out.getvalue() and q["bundle"] not in out.getvalue() and "HTTP_" in out.getvalue())
# App filter JWT scope exact and pagination preservation; no unfiltered request.
diag=sign.Diagnostic();db=items();calls=[]
def transport(url,jwt):
 p=urllib.parse.urlsplit(url)
 data=json.loads(base64.urlsafe_b64decode(jwt.split(".")[1]+"="*((-len(jwt.split(".")[1]))%4)))
 if p.path=="/v1/betaTesters":
  ck(urllib.parse.parse_qs(p.query).get("filter[apps]")==[c["app_id"]])
  ck(data["scope"]==["GET /v1/betaTesters?filter[apps]="+c["app_id"]])
 calls.append(p.path);return copy.deepcopy(db[p.path])
with patch("xcode_help_probe.run",return_value=0):
 gate=make_gate(e,inp(c),q,lambda:int(time.time()),transport,Runner("XCODE_EXIT_FAILURE"),diag)
api=ReadOnlyASC(gate.fields,load_key(gate.key,dict(gate.fields)["public_key_sha256"]),gate.now,transport,diag)
gate.preflight();ck(diag.asc_category=="PASS" and diag.upload_boundary=="NOT_ENTERED")
ck(api.initial()["first_release_empty"] is True)
ck("/v1/betaTesters" in calls and not any(x.endswith("/betaTesters") and "/apps/" in x for x in calls))
for query in ("","?filter%5Bapps%5D=other","?filter%5Bapps%5D="+c["app_id"]+"&filter%5Bapps%5D=other","?filter%5Bapps%5D="+c["app_id"]+"&include=apps","?cursor=next"):
 reject(lambda query=query:api._url(ORIGIN+"/v1/betaTesters"+query,"/v1/betaTesters"))
ck(api._url(ORIGIN+"/v1/betaTesters?cursor=next&filter%5Bapps%5D="+c["app_id"],"/v1/betaTesters"))
# Reproduce schema failure at original upload path while preserving original
# strict guard (no actual assumption about Apple's internal-group fields).
groupPath="/v1/apps/"+c["app_id"]+"/betaGroups"
del db[groupPath]["data"][0]["attributes"]["publicLinkEnabled"]
reject(api.initial);ck(diag.stage=="ASC_GROUP_ATTRS" and diag.asc_category=="RESPONSE_OR_POLICY_REJECTED")
db[groupPath]["data"][0]["attributes"]["publicLinkEnabled"]=False
# Actual integration gate: injected failure before first call vs complete fake
# runner. The diagnostic is never sensitive or a receipt.
for mode in ("before","after"):
 runner=Runner("XCODE_EXIT_FAILURE");diag=sign.Diagnostic()
 with patch("xcode_help_probe.run",return_value=0):
  gate=make_gate(e,inp(c),q,lambda:int(time.time()),transport,runner,diag)
 if mode=="before":
  with patch("operational.execute_apple_once",side_effect=Reject("SECRET_EXCEPTION")):
   ns["ns"]["scenario"]("policy",gate)
  ck(diag.stage=="UPLOAD_LEDGER" and diag.upload_boundary=="NOT_ENTERED" and not runner.calls)
 else:
  out=io.StringIO()
  with contextlib.redirect_stdout(out):ns["ns"]["scenario"](None,gate)
  ck(diag.upload_boundary=="CALL_RETURNED" and len(runner.calls)==1)
  ck("OWNER_UPLOAD_BOUNDARY CALL_BOUNDARY_ENTERED" in out.getvalue())
  ck(q["bundle"] not in out.getvalue())
diag=sign.Diagnostic();diag.upload_boundary="SECRET_MUTATED_BOUNDARY";diag.asc_category="SECRET_MUTATED_CATEGORY"
out=io.StringIO()
with contextlib.redirect_stderr(out):diag.emit()
ck("SECRET_MUTATED" not in out.getvalue() and "boundary=UNKNOWN asc=UNKNOWN" in out.getvalue())
print(f"UPLOAD_DIAGNOSTIC_PC_PASS {n} checks {time.perf_counter()-t:.6f}s; fake API/runner only")
