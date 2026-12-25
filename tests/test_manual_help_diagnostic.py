import sys,pathlib,io,contextlib,subprocess,time
from unittest.mock import patch
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
import manual_help_diagnostic as m
start=time.perf_counter();n=0
def ck(v):
 global n
 assert v
 n+=1
valid="\n".join("  -"+f+" <value>   Example help for "+f+".\n      Additional ordinary text.\n\n" for f in m.FLAGS)+"  -nextOption  unrelated tail"
result=m.excerpts(valid)
ck(set(result)==set(m.FLAGS) and all("Additional ordinary text." in v for v in result.values()))
for bad in (valid.replace("Additional ordinary text.","/private/example"),valid.replace("Additional ordinary text.","someone@example.com"),valid.replace("Additional ordinary text.","https://example.invalid"),valid.replace("Additional ordinary text.","x"*100),valid.replace("Additional ordinary text.","\x1b[31m"),valid.replace("-nextOption","tail"),valid+"\n"+valid,valid.replace("-authenticationKeyID ","-different "),valid.replace("Additional ordinary text.","a "*800)):
 ck(set(m.excerpts(bad) or {})!=set(m.FLAGS))
for rc,want in ((0,0),(2,2)):
 with patch.object(m.subprocess,"run",return_value=subprocess.CompletedProcess([],rc,valid.encode(),b"")):
  out=io.StringIO()
  with contextlib.redirect_stdout(out):ck(m.run()==want)
  ck(("HELP_EXCERPTS_OBSERVED_NOT_AUTHORIZATION" in out.getvalue())==(rc==0))
  ck("unrelated tail" not in out.getvalue())
w=(ROOT/".github/workflows/owner-signing.yml").read_text()
ck("!inputs.help_diagnostic_only &&" in w.split("  sign:\n")[1])
ck("python3 tools/manual_help_diagnostic.py" in w.split("  sign:\n")[0])
ck(w.split("  sign:\n")[0].count("if: ${{ !inputs.help_diagnostic_only }}")==4)
print(f"MANUAL_HELP_DIAGNOSTIC_PC_PASS {n} checks {time.perf_counter()-start:.6f}s")

partial=valid.replace("-authenticationKeyID ","-different ")
with patch.object(m.subprocess,"run",return_value=subprocess.CompletedProcess([],0,partial.encode(),b"")):
 out=io.StringIO()
 with contextlib.redirect_stdout(out):ck(m.run()==2)
 ck("HELP_OPTION_allowProvisioningUpdates:" in out.getvalue() and "HELP_OPTION_authenticationKeyID_UNCONFIRMED" in out.getvalue())
print("PARTIAL_SAFE_EXCERPT_PC_PASS 2 checks")
